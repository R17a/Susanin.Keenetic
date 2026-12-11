#define _GNU_SOURCE
#include "backend.h"
#include "dns_lan.h"
#include "log.h"

#include <fcntl.h>
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <pwd.h>
#include <sys/types.h>
#include <sys/wait.h>

/* Кто держит ipset/xtables (определение ниже): нужен из общих таймаутов. */
static void bt_log_lock_holders(void);

/* Resolve an external tool via the standard Entware/usr search path.
 * Returns 0 with the absolute path in out, or -1 with the bare name
 * (PATH lookup) when not found. */
static int tool_path(const char *name, char *out, size_t n)
{
    static const char *const dirs[] = { "/opt/sbin", "/opt/bin", "/usr/sbin", "/usr/bin" };
    char p[160];
    unsigned i;
    for (i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        snprintf(p, sizeof(p), "%s/%s", dirs[i], name);
        if (access(p, X_OK) == 0) {
            snprintf(out, n, "%s", p);
            return 0;
        }
    }
    snprintf(out, n, "%s", name);
    return -1;
}

static const char *tool_ipset(void)
{
    static char buf[160];
    if (!buf[0])
        tool_path("ipset", buf, sizeof(buf));
    return buf;
}

static const char *tool_conntrack(void)
{
    static char buf[160];
    if (!buf[0])
        tool_path("conntrack", buf, sizeof(buf));
    return buf;
}

/* Пределы ожидания детей. Одиночная утилита (iptables/ipset/conntrack) должна
 * укладываться в 2 с: NDM держит общий xtables-lock, и `iptables -w` может
 * ждать его секундами — без предела главный цикл вставал целиком, а вместе с
 * ним и dns_lan (DNS всей LAN).
 *
 * НО скрипт datapath.sh и провижн — это десятки вызовов: на mipsel `up`
 * занимает 5–15 с. Лимит 2 с убивал его на середине (цепочка SUSANIN уже есть,
 * а jump/ip rule/маршрут — нет), поэтому у скриптов и провижна свой бюджет. */
#define RUN_ARGV_TIMEOUT_MS      2000
#define RUN_SCRIPT_TIMEOUT_MS    30000
#define RUN_PROVISION_TIMEOUT_MS 60000

/* Точка «отдать время», пока ждём внешний процесс. Без неё ожидание (2 с на
 * команду, 60 с на провижн) останавливало всё, что живёт в главном цикле, —
 * в первую очередь DNS-форвардер клиентов: они получали SERVFAIL, хотя
 * проблема была только в ожидании. Колбэк ставит сам форвардер при старте. */
static void (*g_yield_cb)(void);

void backend_set_yield_cb(void (*cb)(void))
{
    g_yield_cb = cb;
}

/* Подождать ms миллисекунд, между шагами отдавая время подсистемам. Шаг 5 мс:
 * форвардер проверяет свои сроки по часам, поэтому чаще и не нужно. */
static void wait_yield(int ms)
{
    int left = ms;

    while (left > 0) {
        int step = left > 5 ? 5 : left;
        usleep((useconds_t)step * 1000);
        if (g_yield_cb)
            g_yield_cb();
        left -= step;
    }
}

/* Командная строка для журнала: argv склеивается через пробел и обрезается.
 * Имя одного процесса не говорит, чем он был занят (`iptables -w -t nat -S`
 * или `ipset restore` ждут разные замки), поэтому в предупреждении о таймауте
 * нужен весь argv, а не только argv[0]. */
static const char *argv_logline(char *buf, size_t n, char *const argv[])
{
    size_t used = 0;
    int i;

    if (!buf || n == 0)
        return "";
    buf[0] = '\0';
    for (i = 0; argv && argv[i]; i++) {
        size_t l = strlen(argv[i]);
        if (used + l + 5 >= n) {
            memcpy(buf + used, " ...", 4);
            used += 4;
            buf[used] = '\0';
            break;
        }
        if (used)
            buf[used++] = ' ';
        memcpy(buf + used, argv[i], l);
        used += l;
        buf[used] = '\0';
    }
    return buf;
}

static int run_argv_to(char *const argv[], int timeout_ms)
{
    pid_t pid = fork();
    int st = -1;
    int waited = 0;

    if (pid < 0)
        return -1;
    if (pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2)
                close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    for (;;) {
        pid_t r = waitpid(pid, &st, WNOHANG);
        if (r == pid)
            break;
        if (r < 0 && errno == EINTR)
            continue;
        if (r < 0)
            return -1;
        if (waited >= timeout_ms) {
            /* Завис (обычно ждёт xtables-lock): убиваем и говорим об этом —
             * иначе одно зависание снова валит DNS всей LAN. Виновников
             * снимаем ДО убийства своего процесса: после SIGKILL держатель
             * lock успевает отпустить набор, и список «кто держал» пуст. */
            char cl[192];
            slogf(SL_WARN, "команда '%s' не уложилась в %d мс — прервана",
                  argv_logline(cl, sizeof(cl), argv), timeout_ms);
            bt_log_lock_holders();
            kill(pid, SIGKILL);
            (void)waitpid(pid, &st, 0);
            return -1;
        }
        wait_yield(10);
        waited += 10;
    }
    if (WIFEXITED(st))
        return WEXITSTATUS(st);
    return -1;
}

static int run_argv(char *const argv[])
{
    return run_argv_to(argv, RUN_ARGV_TIMEOUT_MS);
}

/* ---- Батч ipset-операций ---------------------------------------------------
 * Между backend_batch_begin() и backend_batch_end() все add/del копятся в
 * текстовом буфере и применяются ОДНИМ `ipset restore -exist` — один fork на
 * пачку вместо fork+exec на каждую запись. Это нужно там, где за проход
 * меняются сотни записей:
 *   - resync_sets() после ре-провижна/рестарта (восстановление кэша),
 *   - обновление vpn_always/vpn_never (пины сотен IP за проход).
 * На MIPS каждый fork+exec — единицы миллисекунд, и такой залп держал главный
 * цикл секундами (в это время классификатор не работает и не выставляет
 * метки — «маршрут не строится» с задержкой).
 * Вложенность считается счётчиком; flush — на внешнем end(). */

#define BT_PATH "/tmp/susanin-ipset.batch"
#define BT_MAX (1024 * 1024)
/* Порог «мало памяти» для тяжёлых операций (пачка ipset, провижн): ниже него
 * на этом классе устройств процессы уходят в I/O-шторм (состояние D), скрипты
 * падают по таймауту, и датаплейн разваливается. Лучше переждать. */
#define BT_MEM_LOW_KB 10000
/* Пауза после зависания restore и потолок её удвоения. Первый срок короткий:
 * чаще всего lock держит чужая короткая операция (NDM при пересборке NAT или
 * наша же команда), и 30 с паузы означали полминуты без пинов; при повторах
 * срок удваивается до потолка. */
#define BT_HANG_PAUSE_MS     5000
#define BT_HANG_PAUSE_MAX_MS 600000
/* ipset принимает timeout не больше 2147483 с (INT_MAX/1000). Больше —
 * «Syntax error: ... is out of range» и падает ВСЯ пачка ipset restore;
 * так терялась запись с expire=0x7fffffff («никогда не истекает»).
 * Такие записи отправляем как timeout 0 = бессрочно. */
#define IPSET_MAX_TIMEOUT 2147483

/* TTL для ipset: 0 = бессрочно; всё, что вне 1..2147483, приводим к 0. */
static int ipset_ttl(int ttl)
{
    if (ttl <= 0 || ttl > IPSET_MAX_TIMEOUT)
        return 0;
    return ttl;
}

static char *g_bt;              /* накопленные команды restore */
static size_t g_bt_len, g_bt_cap;
static int g_bt_depth;
static int g_bt_disabled;      /* 1 = батч выключен (конфиг или авария с ipset) */

/* Зависание `ipset restore` было одноразовым (ipset берёт глобальный lock, а
 * его держит NDM при пересборке NAT), но прежняя реакция была необратимой:
 * пачка выбрасывалась, а батч оставался выключенным до перезапуска агента.
 * То есть адреса, которые надо было добавить, не применялись никогда, а
 * оператор видел это только как «списки легли частично». Теперь: пачка
 * сохраняется, батч ставится на паузу, и после паузы делается одна проверка
 * живости ipset — ожил, значит недонесённое применяется и батч возвращается. */
static char *g_bt_orphan;          /* команды из зависшей пачки */
static size_t g_bt_orphan_len;
static int g_bt_paused;
static long long g_bt_retry_at;    /* мс, до которых не трогаем ipset */
static long long g_bt_pause_ms = BT_HANG_PAUSE_MS;

void backend_batch_enable(int on)
{
    g_bt_disabled = on ? 0 : 1;
    if (g_bt_disabled) {
        g_bt_depth = 0;
        g_bt_len = 0;
        g_bt_paused = 0;
        g_bt_pause_ms = BT_HANG_PAUSE_MS;
        free(g_bt_orphan);
        g_bt_orphan = NULL;
        g_bt_orphan_len = 0;
    }
}

/* Выход из паузы и возврат недонесённой пачки — реализация ниже, рядом с
 * поштучным применением (ей нужны bt_now_ms, bt_wait_child и bt_apply_line). */
static void bt_maybe_resume(void);

void backend_batch_begin(void)
{
    if (g_bt_disabled)
        return;
    bt_maybe_resume();
    if (g_bt_paused)
        return;
    g_bt_depth++;
}

static int bt_space(size_t need)
{
    char *p;
    size_t ncap;
    if (g_bt_len + need + 1 <= g_bt_cap)
        return 0;
    if (g_bt_len + need + 1 > BT_MAX)
        return -1;                  /* слишком большая пачка — применим поштучно */
    ncap = g_bt_cap ? g_bt_cap * 2 : 8192;
    while (ncap < g_bt_len + need + 1)
        ncap *= 2;
    p = realloc(g_bt, ncap);
    if (!p)
        return -1;
    g_bt = p;
    g_bt_cap = ncap;
    return 0;
}

/* Добавить строку команды restore. 0 = накоплено, -1 = не вышло (тогда
 * вызывающий сделает обычный fork+exec). */
static int bt_cmd(const char *fmt, ...)
{
    char line[512];
    va_list ap;
    int n;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line), fmt, ap);
    va_end(ap);
    if (n <= 0 || (size_t)n >= sizeof(line))
        return -1;
    if (bt_space((size_t)n) != 0)
        return -1;
    memcpy(g_bt + g_bt_len, line, (size_t)n);
    g_bt_len += (size_t)n;
    return 0;
}

/* Записать накопленный буфер в файл (вход для `ipset restore`). */
static int bt_write_file(void)
{
    int fd = open(BT_PATH, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0)
        return -1;
    if (write(fd, g_bt, g_bt_len) != (ssize_t)g_bt_len) {
        close(fd);
        unlink(BT_PATH);
        return -1;
    }
    close(fd);
    return 0;
}

/* Сколько ждём `ipset restore`. ipset берёт глобальный lock: если процесс
 * завис (например, читает stdin, который не закрывается), ВСЕ последующие
 * вызовы ipset встают намертво, а вместе с ними и главный цикл агента: лог
 * замер, метки не ставились, туннель «умер». Поэтому любой
 * вызов ipset ограничен по времени и при таймауте убивается.
 *
 * Предел — не константа: ipset restore из ~3000 команд на этом CPU занимает
 * ~0,4 с, но пачка растёт вместе с пинами (vpn_always), а система иногда
 * подвисает на записи в журнал/флешку. Фиксированные 1500 мс убивали
 * нормальный (не зависший) процесс, и пачка доливалась порциями по
 * BT_RESUME_MAX — наборы подолгу оставались недополненными. Поэтому база
 * 2000 мс плюс 1 мс на каждый КБ пачки, но не больше потолка. */
#define BT_RESTORE_TIMEOUT_MS     2000
#define BT_RESTORE_TIMEOUT_MAX_MS 15000
#define BT_APPLY_TIMEOUT_MS   2000
/* Предел поштучного применения (fallback, когда restore упал, а ipset жив):
 * не больше BT_FALLBACK_MAX команд и не дольше BT_FALLBACK_MS — иначе залп
 * fork+exec замораживает главный цикл. */
#define BT_FALLBACK_MAX 2000
#define BT_FALLBACK_MS  10000
/* Возврат сохранённой пачки после зависания: порция за проход. Остаток не
 * теряется — он остаётся в буфере и применяется следующим проходом, поэтому
 * порция сознательно небольшая: залп fork+exec замораживает главный цикл.
 * 40 команд оказалось слишком мало: пачка в 100 КБ доливалась минутами, и всё
 * это время пины vpn_always отсутствовали. 200 команд — это доли секунды. */
#define BT_RESUME_MAX 200
#define BT_RESUME_MS  2000

/* Предел ожидания restore для текущей пачки (см. BT_RESTORE_TIMEOUT_MS). */
static int bt_restore_limit(void)
{
    int ms = BT_RESTORE_TIMEOUT_MS + (int)(g_bt_len / 1024);

    if (ms > BT_RESTORE_TIMEOUT_MAX_MS)
        ms = BT_RESTORE_TIMEOUT_MAX_MS;
    return ms;
}

/* Состояние процесса (S/D/R/Z) — по /proc/<pid>/stat. У «зависшего» ipset
 * состояние D означает блокировку в ядре (флешка/лок), S — ожидание в
 * userspace. Разница важна: во втором случае виноват не носитель. */
static void bt_proc_state(pid_t pid, char *out, size_t n)
{
    char path[64], buf[128];
    FILE *f;
    int st = 0;

    snprintf(out, n, "?");
    snprintf(path, sizeof path, "/proc/%ld/stat", (long)pid);
    f = fopen(path, "r");
    if (!f)
        return;
    if (fgets(buf, sizeof buf, f)) {
        char *p = strrchr(buf, ')');
        if (p && sscanf(p + 1, " %c", (char *)&st) == 1)
            snprintf(out, n, "%c", st);
    }
    fclose(f);
}

/* Кто ещё держит ipset. На таймауте restore это единственный способ понять
 * причину: ipset лочит наборы глобально, и «завис» обычно не наш процесс, а
 * ожидание чужого (NDM при пересборке NAT, наша же команда, застрявшая на
 * флешке). Пишем pid, состояние и командную строку — в журнале остаётся
 * виновник, а не только факт таймаута. */
static void bt_log_lock_holders(void)
{
    DIR *d = opendir("/proc");
    struct dirent *de;
    int shown = 0;

    if (!d)
        return;
    while ((de = readdir(d)) != NULL && shown < 5) {
        char path[64], buf[192], st[8] = "?";
        FILE *f;
        int n, i;

        if (de->d_name[0] < '0' || de->d_name[0] > '9')
            continue;
        snprintf(path, sizeof path, "/proc/%.12s/cmdline", de->d_name);
        f = fopen(path, "r");
        if (!f)
            continue;
        n = (int)fread(buf, 1, sizeof buf - 1, f);
        fclose(f);
        if (n <= 0)
            continue;
        buf[n] = '\0';
        for (i = 0; i < n; i++)
            if (buf[i] == '\0')
                buf[i] = ' ';
        if (!strstr(buf, "ipset") && !strstr(buf, "conntrack"))
            continue;
        snprintf(path, sizeof path, "/proc/%.12s/stat", de->d_name);
        f = fopen(path, "r");
        if (f) {
            if (fscanf(f, "%*d %*s %7s", st) != 1)
                snprintf(st, sizeof st, "?");
            fclose(f);
        }
        slogf(SL_WARN, "ipset занят: pid=%s state=%s cmd=%s", de->d_name, st, buf);
        shown++;
    }
    closedir(d);
}

/* Монотонные миллисекунды — для предела поштучного применения. */
static long long bt_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Дождаться ребёнка не дольше timeout_ms. Возврат: код выхода, -1 ошибка,
 * -2 таймаут (ребёнок убит SIGKILL). */
static int bt_wait_child(pid_t pid, int timeout_ms)
{
    int waited = 0, st = -1;
    for (;;) {
        pid_t w = waitpid(pid, &st, WNOHANG);
        if (w == pid)
            return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (w < 0)
            return -1;
        if (waited >= timeout_ms) {
            kill(pid, SIGKILL);
            waitpid(pid, &st, 0);
            return -2;
        }
        wait_yield(20);
        waited += 20;
    }
}

/* Применить пачку одним `ipset restore`, вернуть его код (0 = ок; -2 = завис
 * и был убит). stderr/stdout ребёнка попадает в err. */
static int bt_run_restore(char *err, size_t errsz)
{
    int p[2];
    pid_t pid;
    if (!err || !errsz)
        return -1;
    err[0] = '\0';
    if (pipe(p) != 0)
        return -1;
    pid = fork();
    if (pid == 0) {
        int in = open(BT_PATH, O_RDONLY);
        if (in >= 0) {
            dup2(in, 0);
            if (in > 2)
                close(in);
        }
        /* Без файла restore читал бы унаследованный stdin и мог висеть вечно:
         * в этом случае подставляем /dev/null (пустая пачка → мгновенный EOF). */
        if (in < 0) {
            int dn = open("/dev/null", O_RDONLY);
            if (dn >= 0) {
                dup2(dn, 0);
                if (dn > 2)
                    close(dn);
            }
        }
        dup2(p[1], 1);
        dup2(p[1], 2);
        close(p[0]);
        close(p[1]);
        {
            char *av[4];
            av[0] = (char *)tool_ipset();
            av[1] = "-exist";
            av[2] = "restore";
            av[3] = NULL;
            execvp(av[0], av);
        }
        _exit(127);
    }
    close(p[1]);
    if (pid < 0) {
        close(p[0]);
        return -1;
    }
    /* Без O_NONBLOCK чтение из pipe ниже заблокирует главный цикл, если
     * потомок завис. Не удалось — закрываем канал и убиваем ребёнка. */
    {
        int fl = fcntl(p[0], F_GETFL, 0);
        if (fl < 0 || fcntl(p[0], F_SETFL, fl | O_NONBLOCK) != 0) {
            close(p[0]);
            kill(pid, SIGKILL);
            (void)waitpid(pid, NULL, 0);
            return -1;
        }
    }
    {
        int waited = 0, st = 0;
        int done = 0, timedout = 0;
        int limit = bt_restore_limit();
        while (!done) {
            char tmp[256];
            ssize_t r;
            pid_t w;
            size_t got = strlen(err);
            while ((r = read(p[0], tmp, sizeof(tmp))) > 0) {
                if (got + 1 < errsz) {
                    size_t n = (size_t)r;
                    if (n > errsz - 1 - got)
                        n = errsz - 1 - got;
                    memcpy(err + got, tmp, n);
                    got += n;
                    err[got] = '\0';
                }
            }
            w = waitpid(pid, &st, WNOHANG);
            if (w == pid) {
                done = 1;
                break;
            }
            if (w < 0) {
                done = 1;
                break;
            }
            if (waited >= limit) {
                char cst[8];

                /* Диагностику снимаем ДО SIGKILL: после него держатель lock
                 * успевает отпустить наборы, и список виновников пуст. */
                bt_proc_state(pid, cst, sizeof cst);
                slogf(SL_WARN, "ipset restore не уложился в %d мс (пачка %zu "
                               "байт, процесс в состоянии %s)",
                      limit, g_bt_len, cst);
                bt_log_lock_holders();
                kill(pid, SIGKILL);
                waitpid(pid, NULL, 0);
                timedout = 1;
                break;
            }
            wait_yield(20);
            waited += 20;
        }
        close(p[0]);
        if (timedout)
            return -2;
        return (WIFEXITED(st) ? WEXITSTATUS(st) : -1);
    }
}

/* Применить одну строку restore как обычную команду ipset (fallback).
 * Строка — ровно то, что понимает `ipset restore`: "add SET VAL timeout N". */
static int bt_apply_line(char *line)
{
    char *av[8];
    char *p = line;
    int n = 0;
    int rc;
    pid_t pid;
    while (*p && n < 5) {   /* максимум 5 токенов: 2 фиксированных + 5 + NULL = 8 */
        while (*p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        av[n++] = p;
        while (*p && *p != ' ' && *p != '\t')
            p++;
        if (*p)
            *p++ = '\0';
    }
    if (n < 2)
        return -1;
    pid = fork();
    if (pid < 0)
        return -1;
    if (pid == 0) {
        char *argv[8];
        int k = 0, i;
        int devnull = open("/dev/null", O_WRONLY);
        argv[k++] = (char *)tool_ipset();
        argv[k++] = "-exist";
        for (i = 0; i < n; i++)
            argv[k++] = av[i];
        argv[k] = NULL;
        if (devnull >= 0) {
            dup2(devnull, 1);
            dup2(devnull, 2);
            if (devnull > 2)
                close(devnull);
        }
        execvp(argv[0], argv);
        _exit(127);
    }
    rc = bt_wait_child(pid, BT_APPLY_TIMEOUT_MS);
    return rc;
}

/* Жив ли ipset: один короткий `ipset list -n` с таймаутом. Пробуем редко и
 * только когда батч на паузе, иначе проверка сама стала бы источником вилок. */
static int bt_alive(void)
{
    pid_t pid = fork();
    if (pid < 0)
        return 0;
    if (pid == 0) {
        int dn = open("/dev/null", O_WRONLY);
        char *av[4];
        if (dn >= 0) {
            if (dn != 1 && dn != 2) { dup2(dn, 1); dup2(dn, 2); }
            if (dn > 2)
                close(dn);
        }
        av[0] = (char *)tool_ipset();
        av[1] = (char *)"list";
        av[2] = (char *)"-n";
        av[3] = NULL;
        execvp(av[0], av);
        _exit(127);
    }
    /* Выход 0 = ipset ответил; 1 = «набора нет» тоже нормальный ответ для
     * `list -n`, поэтому любую завершившуюся без таймаута попытку считаем
     * признаком живости, а вот -1/-2 (ошибка/завис) — нет. */
    {
        int rc = bt_wait_child(pid, BT_APPLY_TIMEOUT_MS);
        return rc != -1 && rc != -2;
    }
}

/* Применить буфер команд поштучно, порциями: за проход не больше max_cmds
 * команд и не дольше max_ms. Возврат — сколько БАЙТ разобрано; остаток
 * вызывающий переносит в начало буфера и применит следующим проходом.
 * Раньше остаток за пределом просто пропускался, и после зависания ipset в
 * набор не доезжали сотни записей (на живом роутере — 2232 из пачки), а списки
 * выглядели «применёнными частично». */
static size_t bt_apply_buffer(const char *buf, size_t len, const char *why,
                              int max_cmds, long long max_ms)
{
    size_t off = 0;
    long long t0 = bt_now_ms();
    int ncmd = 0, bad = 0;

    while (off < len) {
        char line[512];
        const char *nl = memchr(buf + off, '\n', len - off);
        size_t l = nl ? (size_t)(nl - (buf + off)) : (len - off);
        size_t step = nl ? ((size_t)(nl - (buf + off)) + 1) : (len - off);
        if (l >= sizeof(line))
            l = sizeof(line) - 1;
        memcpy(line, buf + off, l);
        line[l] = '\0';
        if (l) {
            if (ncmd >= max_cmds || bt_now_ms() - t0 > max_ms)
                break;              /* остаток разберём следующим проходом */
            ncmd++;
            if (bt_apply_line(line) != 0)
                bad++;
        }
        off += step;
    }
    if (off < len)
        slogf(SL_WARN, "%s: применено %d, ошибок %d, остаток (%zu байт) — "
                        "следующим проходом", why, ncmd - bad, bad, len - off);
    else if (bad || ncmd)
        slogf(SL_INFO, "%s: применено %d, ошибок %d", why, ncmd - bad, bad);
    return off;
}

/* Выход из паузы после зависания restore: не раньше срока, и только если ipset
 * отвечает. Недонесённую пачку возвращаем в набор, иначе записи теряются. */
static void bt_maybe_resume(void)
{
    long long now;
    if (!g_bt_paused)
        return;
    now = bt_now_ms();
    if (now < g_bt_retry_at)
        return;
    g_bt_retry_at = now + g_bt_pause_ms;
    if (g_bt_pause_ms < BT_HANG_PAUSE_MAX_MS) {
        g_bt_pause_ms *= 2;
        if (g_bt_pause_ms > BT_HANG_PAUSE_MAX_MS)
            g_bt_pause_ms = BT_HANG_PAUSE_MAX_MS;
    }
    if (!bt_alive())
        return;
    if (g_bt_orphan && g_bt_orphan_len) {
        size_t used = bt_apply_buffer(g_bt_orphan, g_bt_orphan_len,
                                      "ipset ожил: возвращаю пачку после зависания",
                                      BT_RESUME_MAX, BT_RESUME_MS);
        if (used < g_bt_orphan_len) {
            /* Предел прохода: остаток оставляем себе и берём его скоро, не
             * дожидаясь бэкоффа паузы — пачка и так уже задержалась. */
            memmove(g_bt_orphan, g_bt_orphan + used,
                    g_bt_orphan_len - used);
            g_bt_orphan_len -= used;
            g_bt_retry_at = bt_now_ms() + 5000;
            return;                 /* остаёмся в паузе, батч ещё не вернулся */
        }
    }
    free(g_bt_orphan);
    g_bt_orphan = NULL;
    g_bt_orphan_len = 0;
    g_bt_paused = 0;
    g_bt_pause_ms = BT_HANG_PAUSE_MS;
    slogf(SL_WARN, "батч ipset восстановлен без перезапуска агента");
}

/* Свободная память, КБ (/proc/meminfo MemAvailable, иначе MemFree). */
long backend_mem_avail_kb(void)
{
    FILE *f = fopen("/proc/meminfo", "r");
    char line[128];
    long avail = -1, freemem = -1;

    if (!f)
        return -1;
    while (fgets(line, sizeof(line), f)) {
        if (!strncmp(line, "MemAvailable:", 13))
            avail = strtol(line + 13, NULL, 10);
        else if (!strncmp(line, "MemFree:", 8))
            freemem = strtol(line + 8, NULL, 10);
    }
    fclose(f);
    return avail >= 0 ? avail : freemem;
}

/* Нехватка памяти: на этом классе устройств тяжёлые пачки ipset и провижн при
 * нехватке уходят в I/O-шторм (процессы висят в D, скрипты падают по таймауту,
 * датаплейн разваливается). Порог — с запасом на самую большую пачку. */
int backend_mem_low(void)
{
    long kb = backend_mem_avail_kb();

    return kb >= 0 && kb < BT_MEM_LOW_KB;
}

static int bt_flush(void)
{
    char err[256];
    int rc;
    if (!g_bt_len)
        return 0;
    /* Мало памяти — пачку не отправляем: ipset на таком устройстве при
     * нехватке памяти зависает в D, и мы получим ровно тот шторм, от которого
     * защищаемся. Забираем буфер себе и вернёмся через короткую паузу. */
    if (backend_mem_low()) {
        static time_t mem_warned;
        time_t now = time(NULL);

        if (!mem_warned || now - mem_warned >= 300) {
            mem_warned = now;
            slogf(SL_WARN, "мало свободной памяти (%ld КБ) — пачка ipset "
                  "отложена до освобождения", backend_mem_avail_kb());
        }
        g_bt_paused = 1;
        g_bt_pause_ms = 3000;
        g_bt_retry_at = bt_now_ms() + g_bt_pause_ms;
        return 0;
    }
    if (bt_write_file() != 0) {
        g_bt_len = 0;
        return -1;
    }
    rc = bt_run_restore(err, sizeof(err));
    if (rc == -2) {
        /* ipset завис и держит свой lock: повторять поштучно прямо сейчас
         * нельзя — это только плодит зависшие процессы. Но и выбрасывать пачку
         * нельзя: её записи не применились бы никогда. Забираем буфер себе
         * (без копирования), ставим батч на паузу и пробуждаемся по сроку —
         * ожил ipset, значит недонесённое доедет, а батч вернётся сам. */
        slogf(SL_ERROR, "ipset restore завис (больше %d мс) — процесс убит, "
                        "батч на паузе, пачка (%zu байт) сохранена для повторной "
                        "попытки", bt_restore_limit(), g_bt_len);
        bt_log_lock_holders();
        unlink(BT_PATH);
        free(g_bt_orphan);
        g_bt_orphan = g_bt;
        g_bt_orphan_len = g_bt_len;
        g_bt = NULL;
        g_bt_cap = 0;
        g_bt_len = 0;
        g_bt_paused = 1;
        g_bt_pause_ms = BT_HANG_PAUSE_MS;
        g_bt_retry_at = bt_now_ms() + g_bt_pause_ms;
        return 0;
    }
    if (rc != 0) {
        /* restore не принял пачку целиком (одна битая строка роняет весь
         * restore: раньше из-за этого после рестарта не восстанавливался кэш).
         * Применяем поштучно — медленнее, но без потери остальных записей. */
        size_t off = 0;
        int ncmd = 0, bad = 0, skipped = 0;
        long long t0 = bt_now_ms();
        char firstbad[512] = "";
        while (off < g_bt_len) {
            char *nl = memchr(g_bt + off, '\n', g_bt_len - off);
            size_t len = nl ? (size_t)(nl - (g_bt + off)) : (g_bt_len - off);
            if (len) {
                char line[512];
                if (len >= sizeof(line))
                    len = sizeof(line) - 1;
                memcpy(line, g_bt + off, len);
                line[len] = '\0';
                if (ncmd >= BT_FALLBACK_MAX ||
                    bt_now_ms() - t0 > BT_FALLBACK_MS) {
                    skipped++;
                } else {
                    ncmd++;
                    if (bt_apply_line(line) != 0) {
                        if (!bad)
                            snprintf(firstbad, sizeof(firstbad), "%s", line);
                        bad++;
                    }
                }
            }
            off += len + (nl ? 1 : 0);
        }
        {
            char e[200];
            size_t i, j = 0;
            for (i = 0; err[i] && j + 1 < sizeof(e); i++) {
                if (err[i] == '\n' || err[i] == '\r')
                    break;
                e[j++] = err[i];
            }
            e[j] = '\0';
            if (bad || skipped)
                slogf(SL_WARN, "ipset restore rc=%d (%s): применено поштучно %d, "
                               "ошибок %d, пропущено %d (предел), первая: %s",
                      rc, e[0] ? e : "no stderr", ncmd - bad, bad, skipped,
                      firstbad);
            else
                slogf(SL_INFO, "ipset restore rc=%d (%s): применил поштучно %d команд",
                      rc, e[0] ? e : "no stderr", ncmd);
        }
        unlink(BT_PATH);
        g_bt_len = 0;
        return 0;               /* записи всё равно применены */
    }
    unlink(BT_PATH);
    g_bt_len = 0;
    return 0;
}

int backend_batch_end(void)
{
    int rc;
    if (g_bt_depth > 0)
        g_bt_depth--;
    if (g_bt_depth > 0)
        return 0;
    rc = bt_flush();
    if (rc != 0)
        slogf(SL_ERROR, "ipset restore: пачка команд не применена (rc=%d)", rc);
    return rc;
}

/* Run argv capturing combined stdout+stderr into out (truncated to outsz). */
static int run_capture_argv(char *const argv[], char *out, size_t outsz)
{
    int p[2];
    pid_t pid;
    int st = -1;
    size_t n = 0;
    if (out && outsz)
        out[0] = '\0';
    if (pipe(p) != 0)
        return -1;
    pid = fork();
    if (pid < 0) {
        close(p[0]);
        close(p[1]);
        return -1;
    }
    if (pid == 0) {
        close(p[0]);
        dup2(p[1], 1);
        dup2(p[1], 2);
        if (p[1] > 2)
            close(p[1]);
        execvp(argv[0], argv);
        _exit(127);
    }
    close(p[1]);
    {
        char tmp[512];
        ssize_t r;
        int fl = fcntl(p[0], F_GETFL, 0);
        int waited = 0;
        int nb = 0;

        /* Чтение с дедлайном: провижн зовётся из главного цикла, а `iptables -w`
         * может ждать xtables-lock минутами. Без предела цикл вставал целиком
         * (и dns_lan вместе с ним). */
        if (fl >= 0 && fcntl(p[0], F_SETFL, fl | O_NONBLOCK) == 0)
            nb = 1;
        for (;;) {
            r = read(p[0], tmp, sizeof(tmp));
            if (r > 0) {
                if (out && outsz > 1 && n < outsz - 1) {
                    size_t room = outsz - 1 - n;
                    size_t take = (size_t)r < room ? (size_t)r : room;
                    memcpy(out + n, tmp, take);
                    n += take;
                }
                continue;
            }
            if (!nb) {
                /* fcntl не удался: читаем до EOF как раньше */
                if (r == 0)
                    break;
                continue;
            }
            if (r == 0)
                break;              /* EOF: ребёнок закрыл pipe */
            if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)
                break;
            {
                pid_t rp = waitpid(pid, &st, WNOHANG);
                if (rp == pid) {
                    /* ребёнок вышел: дочитать остаток и выйти */
                    while ((r = read(p[0], tmp, sizeof(tmp))) > 0) {
                        if (out && outsz > 1 && n < outsz - 1) {
                            size_t room = outsz - 1 - n;
                            size_t take = (size_t)r < room ? (size_t)r : room;
                            memcpy(out + n, tmp, take);
                            n += take;
                        }
                    }
                    break;
                }
                if (rp < 0 && errno != EINTR)
                    break;
            }
            if (waited >= RUN_PROVISION_TIMEOUT_MS) {
                char cl[192];
                kill(pid, SIGKILL);
                (void)waitpid(pid, &st, 0);
                slogf(SL_WARN, "провижн датаплейна не уложился в %d мс — прерван: '%s'",
                      RUN_PROVISION_TIMEOUT_MS, argv_logline(cl, sizeof(cl), argv));
                close(p[0]);
                if (out && outsz)
                    out[n] = '\0';
                return -1;
            }
            wait_yield(20);
            waited += 20;
        }
        if (out && outsz)
            out[n] = '\0';
    }
    close(p[0]);
    if (waitpid(pid, &st, 0) < 0 && errno != ECHILD)
        return -1;
    if (WIFEXITED(st))
        return WEXITSTATUS(st);
    return -1;
}

/* Log the last non-empty line of captured output (the usual place where the
 * failing tool's error message lands). */
static void log_provision_error(int rc, char *buf)
{
    char *end, *last, *p;
    if (!buf || !buf[0]) {
        slogf(SL_ERROR, "datapath provisioning failed (rc=%d, no output)", rc);
        return;
    }
    end = buf + strlen(buf);
    while (end > buf && (end[-1] == '\n' || end[-1] == '\r' || end[-1] == ' ' ||
                         end[-1] == '\t'))
        *--end = '\0';
    last = buf;
    for (p = buf; p < end; p++)
        if (*p == '\n')
            last = p + 1;
    while (*last == ' ' || *last == '\t')
        last++;
    if (*last)
        slogf(SL_ERROR, "datapath provisioning failed (rc=%d): %s", rc, last);
    else
        slogf(SL_ERROR, "datapath provisioning failed (rc=%d)", rc);
}

static void set_name(char *buf, size_t n, int proto_udp, int phase_ok)
{
    snprintf(buf, n, "susanin_%s_%s", phase_ok ? "ok" : "test",
             proto_udp ? "udp" : "tcp");
}

/* Активный egress: один интерфейс (в конфиге возможен список фейловера). */
static char g_active_egress[64];

/* Runtime-режим датаплейна: интерфейс или tproxy (Xray). В конфиге режим задаёт
 * egress_type, но список egress_interface может содержать псевдо-кандидат
 * "tproxy" (P1): при переключении на него датаплейн
 * пересобирается целиком, при возврате — обратно. -1 = как в конфиге. */
static int g_tproxy_mode = -1;

static int tproxy_active(const susanin_config *c)
{
    if (g_tproxy_mode >= 0)
        return g_tproxy_mode;
    return strcmp(c->egress_type, "tproxy") == 0;
}

/* Псевдо-имя кандидата-резерва через Xray. */
static int is_tproxy_name(const char *s)
{
    return s && (!strcmp(s, "tproxy") || !strcmp(s, "xray"));
}

static const char *active_egress(const susanin_config *c)
{
    /* AY: клиент сам поднимает ay0; egress_interface в конфиге намеренно не
     * перезаписывается и может остаться nwg0/пустым. Скрипту datapath нужен
     * реальный интерфейс — иначе статус врёт «dev=nwg0, up=0». */
    if (strcmp(c->egress_type, "ay") == 0)
        return c->ay_iface[0] ? c->ay_iface : "ay0";
    if (g_active_egress[0])
        return g_active_egress;
    if (c->n_egress > 0 && c->egress_list[0][0])
        return c->egress_list[0];
    if (c->egress_interface[0])
        return c->egress_interface;
    return "nwg0";
}

static void set_env(const susanin_config *c)
{
    char v[64];
    setenv("SUSANIN_EGRESS", active_egress(c), 1);
    setenv("SUSANIN_TABLE", (snprintf(v, sizeof(v), "%d", c->routing_table), v), 1);
    setenv("SUSANIN_MARK_OK", (snprintf(v, sizeof(v), "0x%lx", c->mark_ok), v), 1);
    setenv("SUSANIN_MARK_TEST", (snprintf(v, sizeof(v), "0x%lx", c->mark_test), v), 1);
    setenv("SUSANIN_MARK_MASK", (snprintf(v, sizeof(v), "0x%lx", c->mark_mask), v), 1);
    setenv("SUSANIN_PRI_OK", (snprintf(v, sizeof(v), "%d", c->ip_rule_priority_start), v), 1);
    setenv("SUSANIN_PRI_TEST", (snprintf(v, sizeof(v), "%d", c->ip_rule_priority_start + 1), v), 1);
    setenv("SUSANIN_LAN", c->lan_interfaces[0] ? c->lan_interfaces : "br0", 1);
    setenv("SUSANIN_TTL_TEST", (snprintf(v, sizeof(v), "%d", c->test_ttl), v), 1);
    setenv("SUSANIN_TTL_OK", (snprintf(v, sizeof(v), "%d", c->ok_ttl), v), 1);
    setenv("SUSANIN_DISK_MODE", c->disk_mode[0] ? c->disk_mode : "normal", 1);
    setenv("SUSANIN_TPROXY_PORT",
           (snprintf(v, sizeof(v), "%d",
                     tproxy_active(c) ? c->tproxy_port : 0), v), 1);
    setenv("SUSANIN_UDP_RELAY_PORT",
           (snprintf(v, sizeof(v), "%d", c->udp_relay ? c->udp_relay_port : 0), v), 1);
    setenv("SUSANIN_IPV6_BLOCK", c->ipv6_block ? "1" : "0", 1);
    setenv("SUSANIN_QUIC_BLOCK", c->quic_block ? "1" : "0", 1);
    setenv("SUSANIN_KERNEL_OFFLOAD", c->kernel_offload ? "1" : "0", 1);
    setenv("SUSANIN_KERNEL_EGRESS", c->kernel_egress, 1);
    setenv("SUSANIN_MSS_CLAMP", c->mss_clamp[0] ? c->mss_clamp : "0", 1);
    setenv("SUSANIN_MSS_CLAMP_LAN", c->mss_clamp_lan ? "1" : "0", 1);
    /* T3: DNAT 53 клиентов серверных VPN на резолвер роутера. */
    setenv("SUSANIN_DNS_HIJACK", c->dns_hijack ? "1" : "0", 1);
    setenv("SUSANIN_DNS_HIJACK_TARGET", c->dns_hijack_target, 1);
    /* Port-aware: datapath.sh создаст наборы hash:ip,port и правила dst,dst.
     * По умолчанию 0 — прежнее поведение (наборы hash:ip, матч dst). */
    setenv("SUSANIN_PORT_AWARE", c->port_aware ? "1" : "0", 1);
    /* P5: сторонний прокси на роутере (Teleproxy/MTProxy): метка по uid и
     * вывод в proxy_egress через отдельную таблицу. */
    setenv("SUSANIN_PROXY_UID", c->proxy_uid, 1);
    setenv("SUSANIN_PROXY_EGRESS", c->proxy_egress, 1);
    setenv("SUSANIN_PROXY_TABLE", (snprintf(v, sizeof(v), "%d", c->proxy_table), v), 1);
    setenv("SUSANIN_PROXY_MARK", (snprintf(v, sizeof(v), "0x%lx", c->proxy_mark), v), 1);
    /* AY: датаплейн делает SNAT в туннель (сервер ищет сессию по внутреннему
     * адресу) и ставит обходную метку для собственного UDP-сокета клиента,
     * чтобы его пакеты не попали в тот же туннель. */
    setenv("SUSANIN_AY", strcmp(c->egress_type, "ay") == 0 ? "1" : "0", 1);
    setenv("SUSANIN_AY_MARK", (snprintf(v, sizeof(v), "0x%lx", c->ay_mark), v), 1);
    setenv("SUSANIN_AY_MTU", (snprintf(v, sizeof(v), "%d", c->ay_mtu), v), 1);
    setenv("SUSANIN_AY_IFACE", c->ay_iface[0] ? c->ay_iface : "ay0", 1);
    setenv("SUSANIN_AY_TUN_IP", c->ay_tun_ip, 1);
}

static int run_script(const susanin_config *c, const char *a1, const char *a2)
{
    char *argv[5];
    argv[0] = "sh";
    argv[1] = "/opt/susanin/tools/datapath.sh";
    argv[2] = (char *)a1;
    argv[3] = (char *)a2;
    argv[4] = NULL;
    set_env(c);
    return run_argv_to(argv, RUN_SCRIPT_TIMEOUT_MS);
}

/* Снять DNAT-перехват DNS клиентов. Нужен при выключении dns_lan на лету:
 * правила остаются и шлют DNS в уже закрытый порт форвардера — клиенты
 * получают тишину вместо ответа. Штатный stop снимает цепь сам (susanin.sh),
 * но reload — нет. */
int backend_dns_lan_down(const susanin_config *c)
{
    return run_script(c, "dns-lan-down", NULL);
}

int backend_dns_lan_up(const susanin_config *c)
{
    return run_script(c, "dns-lan-up", NULL);
}

/* Пересборка netfilter у NDM может попасть ровно в середину нашего скрипта:
 * цепочку сносят между `-N` и `-A`, и первая попытка падает с «No chain/
 * target/match by that name». Без повтора окно без правил тянулось до
 * следующей плановой проверки — минуты, всё это время помеченный трафик шёл
 * напрямую. Повтор дешевле: на успехе цикл завершается сразу. */
#define PROVISION_TRIES    3
#define PROVISION_RETRY_MS 400

int backend_provision(const susanin_config *c)
{
    char *argv[4];
    char out[2048];
    int rc = -1;
    int try;
    argv[0] = "sh";
    argv[1] = "/opt/susanin/tools/datapath.sh";
    argv[2] = "up";
    argv[3] = NULL;
    set_env(c);
    for (try = 1; try <= PROVISION_TRIES; try++) {
        out[0] = '\0';
        rc = run_capture_argv(argv, out, sizeof(out));
        if (rc == 0)
            return 0;
        if (try < PROVISION_TRIES)
            wait_yield(PROVISION_RETRY_MS);
    }
    log_provision_error(rc, out);
    return rc;
}

/* P5 отдельно от датаплейна: правила «трафик стороннего прокси -> proxy_egress»
 * не зависят от tproxy/Xray. Вызывается, когда датаплейн снят в fail-open
 * (Xray умер), чтобы MTProxy продолжал ходить в туннель. */
int backend_p5_up(const susanin_config *c)
{
    if (!c || !c->proxy_uid[0] || !c->proxy_egress[0])
        return 0;
    return run_script(c, "p5", NULL);
}

int backend_p5_down(const susanin_config *c)
{
    if (!c || !c->proxy_uid[0])
        return 0;
    return run_script(c, "p5-down", NULL);
}

/* Отметка о последнем ре-провижене (для наблюдаемости в status/diagnose). */
#define DP_REPROV_FILE "/opt/susanin/var/dp-reprov"

void backend_mark_reprov(const char *reason)
{
    FILE *fp = fopen(DP_REPROV_FILE, "w");
    if (!fp)
        return;
    fprintf(fp, "%ld %s\n", (long)time(NULL),
            (reason && reason[0]) ? reason : "re-provision");
    fclose(fp);
}

int backend_read_reprov(long *when, char *reason, size_t reasonsz)
{
    FILE *fp = fopen(DP_REPROV_FILE, "r");
    char line[256], r[200] = "";
    long t = 0;
    if (!fp)
        return -1;
    if (!fgets(line, sizeof(line), fp)) {
        fclose(fp);
        return -1;
    }
    fclose(fp);
    if (sscanf(line, "%ld %199[^\n]", &t, r) < 1)
        return -1;
    if (when)
        *when = t;
    if (reason && reasonsz)
        snprintf(reason, reasonsz, "%s", r);
    return 0;
}

/* Снимок аудита потоков «помечено в VPN, а идёт напрямую»: пишет движок,
 * читает `status` (отдельный процесс). В soft — tmpfs: журнала там нет, и это
 * единственный канал наблюдаемости, а носитель не трогаем. Пути — в backend.h
 * (их же читает status, которому нужен и «чужой» путь после смены режима). */
const char *backend_flowaudit_path(const susanin_config *c)
{
    if (c && !strcmp(c->disk_mode, "soft"))
        return FLOWAUDIT_SOFT_FILE;
    return FLOWAUDIT_FILE;
}

void backend_write_flowaudit(const susanin_config *c, unsigned long marked,
                             unsigned long direct, unsigned long swept)
{
    const char *path = backend_flowaudit_path(c);
    char tmp[128];
    FILE *fp;

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fp = fopen(tmp, "w");
    if (!fp)
        return;
    fprintf(fp, "marked=%lu marked_direct=%lu swept=%lu\n", marked, direct, swept);
    fclose(fp);
    rename(tmp, path);
}

static const char *tool_iptables(void)
{
    static char buf[160];
    if (!buf[0])
        tool_path("iptables", buf, sizeof(buf));
    return buf;
}

static const char *tool_ip(void)
{
    static char buf[160];
    if (!buf[0])
        tool_path("ip", buf, sizeof(buf));
    return buf;
}

/* Занят ли xtables-lock. iptables — общий ресурс: пока NDM пересобирает свои
 * правила, `-S`/`-C` завершается кодом 4 («Another app is currently holding the
 * xtables lock»). Правило при этом на месте — это не «датаплейн пропал». */
int backend_xt_locked(int rc, const char *out)
{
    if (rc == BACKEND_XT_LOCK_RC)
        return 1;
    return (out && strstr(out, "xtables lock")) ? 1 : 0;
}

/* Проверочный вызов с ретраями на xtables-lock. Без него агент считал занятый
 * замок пропажей правил: писал "data plane missing", перепровижнил датаплейн и
 * помечал списки грязными. rc=4 случался до 5 раз за 45 с,
 * а ложные срабатывания шли раз в 1–2 минуты. */
#define XT_LOCK_RETRIES 4
#define XT_LOCK_WAIT_US (120 * 1000)
/* Замок не отпустили за все ретраи: проверить правило нельзя, но это НЕ
 * доказательство, что его нет. T6: на 0.4.1 такой rc=4 приводил к ложному
 * «data plane missing», ре-провижну и пометке списков грязными каждые 5 с. */
#define XT_BUSY (-2)

static int run_check(char *const argv[], char *out, size_t outsz)
{
    int rc = -1, i;
    for (i = 0; i < XT_LOCK_RETRIES; i++) {
        if (i) {
            if (out && outsz)
                out[0] = '\0';
            wait_yield(XT_LOCK_WAIT_US / 1000);
        }
        rc = out ? run_capture_argv(argv, out, outsz) : run_argv(argv);
        if (!backend_xt_locked(rc, out))
            return rc;
    }
    slogf(SL_DEBUG, "ready check: xtables lock busy after %d tries (rc=%d) — "
                    "assume OK, retry on next pass", XT_LOCK_RETRIES, rc);
    return XT_BUSY;
}

/* Жив ли хоть один кандидат-интерфейс (не псевдоним tproxy/xray). Нужен, чтобы
 * не требовать маршрут в таблице, когда VPN-подключение отключили и интерфейс
 * исчез: маршрут уходит вместе с ним, и это не повреждение датаплейна. */
static int egress_any_present(const susanin_config *c)
{
    int i;
    char p[128];
    for (i = 0; i < c->n_egress; i++) {
        if (is_tproxy_name(c->egress_list[i]))
            continue;
        snprintf(p, sizeof(p), "/sys/class/net/%s", c->egress_list[i]);
        if (access(p, F_OK) == 0)
            return 1;
    }
    return 0;
}

/* Есть ли в списке интерфейсов запись с данным префиксом и корректным хвостом
 * (`oc`, `oc+`, `oc0`…; `wdtt`, `wdtt0`…). Подстрочное совпадение вроде
 * `vpn_ocean0` не считается. */
static int iface_prefix_in_list(const char *list, const char *pfx)
{
    size_t n = strlen(pfx);
    const char *p = list;
    while (p && *p) {
        const char *e;
        char c;
        while (*p == ',' || *p == ' ' || *p == '\t')
            p++;
        if (!*p)
            break;
        e = p;
        while (*e && *e != ',' && *e != ' ' && *e != '\t')
            e++;
        if ((size_t)(e - p) >= n && !strncmp(p, pfx, n)) {
            c = p[n];
            if (c == '+' || c == '\0' || c == ',' || c == ' ' ||
                c == '\t' || (c >= '0' && c <= '9'))
                return 1;
        }
        p = e;
    }
    return 0;
}

/* Готов ли датаплейн? Проверяем ФАКТИЧЕСКИЙ режим (g_tproxy_mode), а не
 * cfg->egress_type: после переключения кандидата конфиг и ядро могут
 * расходиться, и сравнение с конфигом давало вечный false → цикл
 * «data plane missing» каждые 5–15 c.
 * tproxy: нужны nat REDIRECT / mangle TPROXY / ip rule 0x1.
 * interface: цепочки SUSANIN МАЛО — NDM может снести ip rule, default в таблице
 * или разрешение в filter/FORWARD, и тогда метка ставится, а трафик идёт
 * напрямую (снаружи это «vpn_always не работает»). */
/* Причина, по которой проверка не прошла: нужна не только для лога, но и для
 * решения «рвать ли conntrack после ре-провижна» (см. backend_why_is_redirect). */
static void why_set(char *why, size_t whysz, const char *s)
{
    if (why && whysz)
        snprintf(why, whysz, "%s", s);
}

static int be_ready_int(const susanin_config *c, int *unknown,
                        char *why, size_t whysz)
{
    char *argv[6];
    char out[8192], needle[96];
    int rc;

    if (unknown)
        *unknown = 0;
    if (why && whysz)
        why[0] = '\0';

    argv[0] = (char *)tool_iptables();
    argv[1] = "-t";
    argv[2] = "mangle";
    argv[3] = "-S";
    argv[4] = "SUSANIN";
    argv[5] = NULL;
    /* Буфер обязателен: без него текстовая детекция «xtables lock» невозможна
     * и остаётся только код 4, а iptables разных сборок отдаёт 1 с тем же
     * сообщением. Плюс содержимое цепочки видно только по выводу -S. */
    rc = run_check(argv, out, sizeof(out));
    if (rc == XT_BUSY) {
        if (unknown)
            *unknown = 1;
        return 1;               /* проверить нельзя — не объявляем пропажу */
    }
    if (rc != 0) {
        why_set(why, whysz, "chain SUSANIN");
        return 0;
    }
    /* Цепочка существует — НЕ то же самое, что «датаплейн на месте»: NDM и
     * `iptables -F` снимают правила, оставляя пустую пользовательскую
     * цепочку, и прежняя проверка считала это готовностью навсегда. */
    if (!strstr(out, "-A SUSANIN")) {
        why_set(why, whysz, "chain SUSANIN (empty)");
        return 0;
    }

    /* dns_lan=1 ставит перехват DNS клиентов LAN в отдельную nat-цепочку, и
     * пересборка NDM сносит её вместе с остальными. Проверка о ней не знала:
     * датаплейн считался целым, а DNS клиентов молча шёл мимо туннеля до
     * ручного restart. Требуем цепочку только после того, как её хотя бы раз
     * видели: если установка её не создаёт (нет LAN-адреса), иначе вышел бы
     * вечный цикл пересборки. */
    if (c->dns_lan && dns_lan_active()) {
        static int dnslan_seen;
        char *da[6];
        int drc;
        da[0] = (char *)tool_iptables();
        da[1] = "-t"; da[2] = "nat"; da[3] = "-S";
        da[4] = (char *)"SUSANIN_DNSLAN"; da[5] = NULL;
        drc = run_check(da, out, sizeof(out));
        if (drc == XT_BUSY) {
            if (unknown)
                *unknown = 1;
            return 1;
        }
        if (drc != 0 || !strstr(out, "-A SUSANIN_DNSLAN")) {
            if (dnslan_seen) {
                why_set(why, whysz, "dns_lan DNAT chain");
                return 0;
            }
        } else {
            dnslan_seen = 1;
        }
    }

    /* T3: dns_hijack ставит DNAT 53 для клиентов серверных VPN (oc+/wdtt+), в
     * том числе шаблоном `-i oc+` без живого клиента. Признак готовности —
     * отдельная цепочка SUSANIN_DNSHIJ с правилами. Комментарий для этого не
     * годится: модуля xt_comment на части прошивок Keenetic нет («No
     * chain/target/match by that name»), правило с комментарием добавить
     * невозможно, и проверка требовала того, чего установка не могла создать —
     * агент пересобирал датаплейн бесконечно. */
    if (c->dns_hijack &&
        (iface_prefix_in_list(c->lan_interfaces, "oc") ||
         iface_prefix_in_list(c->lan_interfaces, "wdtt") ||
         iface_prefix_in_list(c->lan_interfaces, "wdttraw"))) {
        char *na[6];
        na[0] = (char *)tool_iptables();
        na[1] = "-t"; na[2] = "nat"; na[3] = "-S";
        na[4] = (char *)"SUSANIN_DNSHIJ"; na[5] = NULL;
        rc = run_check(na, out, sizeof(out));
        if (rc == XT_BUSY) {
            if (unknown)
                *unknown = 1;
            return 1;
        }
        /* `-S` печатает `-N SUSANIN_DNSHIJ` и строки `-A SUSANIN_DNSHIJ ...`:
         * пустая цепочка готовностью не считается. */
        if (rc != 0 || !strstr(out, "-A SUSANIN_DNSHIJ")) {
            why_set(why, whysz, "dns hijack chain");
            return 0;
        }
    }

    if (tproxy_active(c)) {
        /* TCP REDIRECT -> tproxy_port */
        snprintf(needle, sizeof(needle), "-j REDIRECT --to-ports %d", c->tproxy_port);
        argv[0] = (char *)tool_iptables();
        argv[1] = "-t"; argv[2] = "nat"; argv[3] = "-S"; argv[4] = "PREROUTING"; argv[5] = NULL;
        rc = run_check(argv, out, sizeof(out));
        if (rc == XT_BUSY) {
            if (unknown)
                *unknown = 1;
            return 1;
        }
        if (rc != 0 || !strstr(out, needle)) {
            why_set(why, whysz, "nat REDIRECT (TCP)");
            return 0;
        }

        /* UDP TPROXY -> udp_relay_port (если релей включён) */
        if (c->udp_relay) {
            snprintf(needle, sizeof(needle), "TPROXY --on-port %d", c->udp_relay_port);
            argv[0] = (char *)tool_iptables();
            argv[1] = "-t"; argv[2] = "mangle"; argv[3] = "-S"; argv[4] = "PREROUTING"; argv[5] = NULL;
            rc = run_check(argv, out, sizeof(out));
            if (rc == XT_BUSY) {
                if (unknown)
                    *unknown = 1;
                return 1;
            }
            if (rc != 0 || !strstr(out, needle)) {
                why_set(why, whysz, "mangle TPROXY (UDP)");
                return 0;
            }
        }

        /* ip rule fwmark 0x1 -> table (доставка TPROXY) */
        {
            char *ipargv[4];
            snprintf(needle, sizeof(needle), "fwmark 0x1 lookup %d", c->routing_table);
            ipargv[0] = (char *)tool_ip();
            ipargv[1] = "rule"; ipargv[2] = "show"; ipargv[3] = NULL;
            rc = run_check(ipargv, out, sizeof(out));
            if (rc == XT_BUSY) {
                if (unknown)
                    *unknown = 1;
                return 1;
            }
            if (rc != 0 || !strstr(out, needle)) {
                why_set(why, whysz, "ip rule tproxy");
                return 0;
            }
        }
        return 1;
    }

    /* interface-режим: цепочки SUSANIN мало. Если NDM снёс ip rule/маршрут или
     * пропало разрешение в filter/FORWARD, метка ставится, а пакет уходит
     * напрямую — снаружи это выглядит как «vpn_always не работает». */
    {
        char *ipargv[6];
        char tbl[16];
        snprintf(tbl, sizeof(tbl), "%d", c->routing_table);
        snprintf(needle, sizeof(needle), "fwmark 0x%lx/0x%lx lookup %d",
                 (unsigned long)c->mark_ok, (unsigned long)c->mark_mask,
                 c->routing_table);
        ipargv[0] = (char *)tool_ip();
        ipargv[1] = "rule"; ipargv[2] = "show"; ipargv[3] = NULL;
        rc = run_check(ipargv, out, sizeof(out));
        if (rc == XT_BUSY) {
            if (unknown)
                *unknown = 1;
            return 1;
        }
        if (rc != 0 || !strstr(out, needle)) {
            why_set(why, whysz, "ip rule ok");
            return 0;
        }

        /* Маршрут в таблице проверяем ТОЛЬКО пока жив хоть один кандидат.
         * Когда VPN отключают в Keenetic, интерфейс исчезает и ядро вместе с ним
         * удаляет `default dev <iface>`: это НЕ повод перепровижнить датаплейн
         * (иначе цикл «data plane missing» каждые 5 c, падение dp_ok и 60 c
         * бэкоффа). Health сам объявит egress DOWN и уйдёт в fail-open, а
         * маршрут восстановится на tunnel_up (backend_set_egress). */
        if (egress_any_present(c)) {
            ipargv[0] = (char *)tool_ip();
            ipargv[1] = "route"; ipargv[2] = "show"; ipargv[3] = "table";
            ipargv[4] = tbl; ipargv[5] = NULL;
            rc = run_check(ipargv, out, sizeof(out));
            if (rc == XT_BUSY) {
                if (unknown)
                    *unknown = 1;
                return 1;
            }
            if (rc != 0 || !strstr(out, "default")) {
                why_set(why, whysz, "route table");
                return 0;
            }
        }

        /* Политика Keenetic — FORWARD DROP; без ACCEPT по нашей метке клиенты
         * серверных VPN (oc+/wdtt+) не доходят до туннеля. */
        {
            char mbuf[48];
            char *fargv[12];
            snprintf(mbuf, sizeof(mbuf), "0x%lx/0x%lx",
                     (unsigned long)c->mark_ok, (unsigned long)c->mark_mask);
            fargv[0] = (char *)tool_iptables();
            fargv[1] = "-t"; fargv[2] = "filter"; fargv[3] = "-C";
            fargv[4] = "FORWARD"; fargv[5] = "-m"; fargv[6] = "mark";
            fargv[7] = "--mark"; fargv[8] = mbuf; fargv[9] = "-j";
            fargv[10] = "ACCEPT"; fargv[11] = NULL;
            rc = run_check(fargv, out, sizeof(out));
            if (rc == XT_BUSY) {
                if (unknown)
                    *unknown = 1;
                return 1;
            }
            if (rc != 0) {
                why_set(why, whysz, "FORWARD ACCEPT (mark)");
                return 0;
            }
        }
    }

    /* P5: если настроен вывод стороннего прокси через туннель — проверяем,
     * что метка по uid и ip rule на месте (NDM/перезагрузка могли снести).
     * Кэш 30 с: backend_ready вызывается каждые 5 с (fast check), а здесь два
     * форка (iptables -S OUTPUT, ip rule show) — на MIPS это лишний xtables-lock
     * и CPU. Просрочка кэша — ровно прежняя проверка. */
    if (c->proxy_uid[0] && c->proxy_egress[0]) {
        static time_t p5_ok_at;
        time_t p5now = time(NULL);
        if (p5_ok_at && p5now - p5_ok_at < 30)
            goto p5_cached;
        p5_ok_at = 0;
        {
        /* proxy_uid может быть числовым: на Keenetic /etc/passwd read-only и
         * пользователя не добавить. iptables понимает числовой uid. */
        unsigned proxy_uid_num = 0;
        int numeric = (c->proxy_uid[0] >= '0' && c->proxy_uid[0] <= '9');
        char *pargv[6];
        if (numeric) {
            char *endp = 0;
            unsigned long v = strtoul(c->proxy_uid, &endp, 10);
            if (!endp || *endp != '\0') {
                why_set(why, whysz, "p5 uid");
                return 0;
            }
            proxy_uid_num = (unsigned)v;
        } else {
            struct passwd *pw = getpwnam(c->proxy_uid);
            if (!pw) {          /* пользователя нет — правило не поставить */
                why_set(why, whysz, "p5 uid");
                return 0;
            }
            proxy_uid_num = (unsigned)pw->pw_uid;
        }
        snprintf(needle, sizeof(needle), "--uid-owner %u", proxy_uid_num);
        pargv[0] = (char *)tool_iptables();
        pargv[1] = "-t"; pargv[2] = "mangle"; pargv[3] = "-S"; pargv[4] = "OUTPUT"; pargv[5] = NULL;
        rc = run_check(pargv, out, sizeof(out));
        if (rc == XT_BUSY) {
            if (unknown)
                *unknown = 1;
            return 1;
        }
        if (rc != 0 || !strstr(out, needle)) {
            why_set(why, whysz, "p5 uid rule");
            return 0;
        }

        snprintf(needle, sizeof(needle), "fwmark 0x%lx/0x%lx lookup %d",
                 c->proxy_mark, c->proxy_mark, c->proxy_table);
        pargv[0] = (char *)tool_ip();
        pargv[1] = "rule"; pargv[2] = "show"; pargv[3] = NULL;
        rc = run_check(pargv, out, sizeof(out));
        if (rc == XT_BUSY) {
            if (unknown)
                *unknown = 1;
            return 1;
        }
        if (rc != 0 || !strstr(out, needle)) {
            why_set(why, whysz, "p5 ip rule");
            return 0;
        }
        p5_ok_at = p5now;
        }
    }
p5_cached:
    return 1;
}

int backend_ready(const susanin_config *c)
{
    return be_ready_int(c, NULL, NULL, 0);
}

/* То же, но различает «проверено, на месте» и «проверить не удалось»:
 * *unknown = 1, если хотя бы одна проверка упёрлась в занятый xtables-лок.
 * Без этого движок не мог отличить «всё хорошо» от «мы ничего не знаем» и
 * молчал, пока лок удерживали минуты. */
int backend_ready_ex(const susanin_config *c, int *unknown)
{
    return be_ready_int(c, unknown, NULL, 0);
}

/* Та же проверка + имя не прошедшего правила в why (для dp-reprov и решения
 * о сбросе conntrack). */
int backend_ready_why(const susanin_config *c, int *unknown,
                      char *why, size_t whysz)
{
    return be_ready_int(c, unknown, why, whysz);
}

/* Пропало правило, из-за которого уже помеченный поток уходит напрямую:
 * REDIRECT/TPROXY не применяются к установленным сессиям, а ip rule не
 * доставляет помеченное в таблицу. Пропажа FORWARD ACCEPT или маршрута такого
 * класса потоков не создаёт — там пакет до Xray доходит. */
int backend_why_is_redirect(const char *why)
{
    if (!why || !why[0])
        return 0;
    if (strstr(why, "REDIRECT") || strstr(why, "TPROXY") || strstr(why, "ip rule"))
        return 1;
    return 0;
}

/* Check the environment the data plane needs: external tools and the egress
 * interface. Returns 0, or -1 with a human-readable reason in err. */
/* LISTEN на порту в одном из /proc-файлов (tcp = IPv4, tcp6 = IPv6).
 * Xray dokodemo-door слушает обычно `::` (IPv6), поэтому проверять только
 * /proc/net/tcp недостаточно. */
static int listen_in_proc(const char *path, int port)
{
    FILE *fp = fopen(path, "r");
    char line[256];
    if (!fp)
        return 0;
    if (!fgets(line, sizeof(line), fp)) {   /* заголовок */
        fclose(fp);
        return 0;
    }
    while (fgets(line, sizeof(line), fp)) {
        char local[64] = "", rem[64] = "", sthex[16] = "";
        char *colon;
        if (sscanf(line, "%*s %63s %63s %15s", local, rem, sthex) != 3)
            continue;
        colon = strrchr(local, ':');
        if (!colon)
            continue;
        if ((unsigned)strtoul(sthex, NULL, 16) == 0x0A &&
            (unsigned)strtoul(colon + 1, NULL, 16) == (unsigned)port) {
            fclose(fp);
            return 1;
        }
    }
    fclose(fp);
    return 0;
}

/* Слушает ли кто-нибудь TCP-порт на локальном адресе (IPv4 или IPv6).
 * Нужен для tproxy: без живого Xray поднимать REDIRECT/TPROXY нельзя —
 * иначе помеченный трафик уйдёт «в никуда». Если /proc/net/tcp недоступен —
 * не блокируем (возвращаем 1). */
int backend_local_listen(int port)
{
    FILE *probe = fopen("/proc/net/tcp", "r");
    if (!probe)
        return 1;               /* проверить нельзя — не мешаем */
    fclose(probe);
    if (listen_in_proc("/proc/net/tcp", port))
        return 1;
    if (listen_in_proc("/proc/net/tcp6", port))
        return 1;
    return 0;
}

int backend_preflight(const susanin_config *c, char *err, size_t errsz)
{
    char p[320];
    if (access(tool_iptables(), X_OK) != 0) {
        snprintf(err, errsz, "iptables not found (opkg update && opkg install iptables)");
        return -1;
    }
    if (access(tool_ipset(), X_OK) != 0) {
        snprintf(err, errsz, "ipset not found (opkg update && opkg install ipset)");
        return -1;
    }
    if (access(tool_conntrack(), X_OK) != 0) {
        snprintf(err, errsz, "conntrack not found (opkg update && opkg install conntrack)");
        return -1;
    }
    if (tool_path("ip", p, sizeof(p)) != 0) {
        snprintf(err, errsz, "'ip' not found (install iproute2 or busybox ip)");
        return -1;
    }
    /* Для egress_type=ay интерфейс создаёт сам клиент; его отсутствие — не
     * ошибка preflight: пока сессии нет, движок и не поднимает правила. */
    if (strcmp(c->egress_type, "ay") != 0 && c->egress_interface[0]) {
        /* Список кандидатов (фейловер): достаточно одного живого. */
        int i, alive = 0, miss = 0;
        char missing[200];
        missing[0] = '\0';
        for (i = 0; i < c->n_egress; i++) {
            size_t l;
            if (!c->egress_list[i][0])
                continue;
            snprintf(p, sizeof(p), "/sys/class/net/%s", c->egress_list[i]);
            if (access(p, F_OK) == 0) {
                alive = 1;
                continue;
            }
            miss++;
            l = strlen(missing);
            snprintf(missing + l, sizeof(missing) - l, "%s%s",
                     l ? ", " : "", c->egress_list[i]);
        }
        if (!alive) {
            snprintf(err, errsz,
                     "egress interface '%s' not found: none of the candidates exists "
                     "(check egress_interface in susanin.conf)",
                     c->egress_interface);
            return -1;
        }
        if (miss > 0)
            slogf(SL_WARN,
                  "preflight: egress %s отсутствует (кандидатов %d) — ждём подъёма туннеля",
                  missing, c->n_egress);
    }
    return 0;
}

int backend_teardown(const susanin_config *c)
{
    return run_script(c, "down", NULL);
}

/* Переключить default в таблице VPN на указанный egress (фейловер).
 * Спец-значение "tproxy"/"xray": переключение РЕЖИМА датаплейна на Xray —
 * правила interface и tproxy взаимоисключающие, поэтому делаем down+up.
 * Fail-safe: если Xray не слушает порт, режим не меняем. */
int backend_set_egress(const susanin_config *c, const char *iface)
{
    int rc, want_tproxy, was_tproxy;
    if (!iface || !iface[0])
        return -1;
    want_tproxy = is_tproxy_name(iface);
    was_tproxy = tproxy_active(c);
    /* Режим задан конфигом как tproxy, а в списке egress стоит физический
     * интерфейс: это транспорт/резерв Xray, а НЕ запрос на смену режима.
     * Раньше здесь выполнялся teardown tproxy -> interface на каждом старте
     * (регрессия 0.4.0.RC1): правила REDIRECT снимались, а backend_ready()
     * продолжал требовать их по конфигу — отсюда вечный цикл
     * «data plane missing» и адреса из vpn_always, уходящие напрямую. */
    if (was_tproxy && !want_tproxy && strcmp(c->egress_type, "tproxy") == 0) {
        snprintf(g_active_egress, sizeof(g_active_egress), "%s", iface);
        return 0;
    }
    if (want_tproxy && !backend_local_listen(c->tproxy_port)) {
        slogf(SL_ERROR,
              "egress %s: Xray не слушает порт %d — в tproxy-режим не перехожу",
              iface, c->tproxy_port);
        return -1;
    }
    if (want_tproxy && was_tproxy)
        return 0;                    /* уже в tproxy-режиме — делать нечего */
    if (want_tproxy != was_tproxy) {
        g_tproxy_mode = want_tproxy ? 1 : 0;
        /* Активный egress выставляем ДО теардауна/провижна: datapath.sh берёт
         * его из SUSANIN_EGRESS (set_env -> active_egress()), иначе после
         * возврата из tproxy маршрут встал бы на первый интерфейс конфига, а не
         * на запрошенный. */
        if (want_tproxy)
            g_active_egress[0] = '\0';   /* имя интерфейса здесь не нужно */
        else
            snprintf(g_active_egress, sizeof(g_active_egress), "%s", iface);
        (void)backend_teardown(c);
        rc = backend_provision(c);
        if (rc != 0) {
            slogf(SL_ERROR, "egress %s: пере-провижн датаплейна не удался (rc=%d)",
                  iface, rc);
            g_tproxy_mode = -1;      /* оставляем режим «по конфигу» */
            return rc;
        }
        slogf(SL_INFO, "egress: режим датаплейна -> %s",
              want_tproxy ? "tproxy" : "interface");
        return 0;
    }
    snprintf(g_active_egress, sizeof(g_active_egress), "%s", iface);
    rc = run_script(c, "egress", iface);
    if (rc != 0)
        slogf(SL_ERROR, "egress %s: переключение не удалось (rc=%d)", iface, rc);
    return rc;
}

/* Удалить из conntrack все потоки с нашей VPN-меткой (при фейловере). */
int backend_ct_flush_vpn(const susanin_config *c)
{
    char *argv[6];
    char m[64];
    snprintf(m, sizeof(m), "0x%lx/0x%lx", c->mark_ok, c->mark_mask);
    argv[0] = (char *)tool_conntrack();
    argv[1] = "-D";
    argv[2] = "--mark";
    argv[3] = m;
    argv[4] = NULL;
    return run_argv(argv);
}

/* Удалить из conntrack все потоки к указанному IP (после смены списка
 * vpn_never: адрес должен идти напрямую, а не по старому VPN-маршруту). */
int backend_ct_flush_ip(const char *ip)
{
    char *argv[6];
    if (!ip || !ip[0])
        return -1;
    argv[0] = (char *)tool_conntrack();
    argv[1] = "-D";
    argv[2] = "-d";
    argv[3] = (char *)ip;
    argv[4] = NULL;
    return run_argv(argv);
}

/* Значение элемента набора: в port-aware режиме — "ip,протокол:порт" (наборы
 * hash:ip,port), иначе обычный "ip". Протокол указывать ОБЯЗАТЕЛЬНО: в
 * hash:ip,port элемент без протокола считается TCP, и UDP-пакет с ним не
 * совпадёт (проверка Claude по документации ipset). В состоянии (state_key) для
 * тех же пар используется форма "ip:порт" — протокол там задан самим набором. */
void backend_ipset_value(const susanin_config *c, const char *ip, int port,
                         int proto_udp, char *out, size_t n)
{
    if (!out || !n)
        return;
    if (c && c->port_aware && port > 0)
        snprintf(out, n, "%.52s,%s:%d", ip ? ip : "", proto_udp ? "udp" : "tcp", port);
    else
        snprintf(out, n, "%s", ip ? ip : "");
}

/* Наборы могли быть снесены (fail-open, перезагрузка, NDM). Если `ipset add`
 * вернул ошибку «set does not exist», пересоздаём наборы и повторяем один раз.
 * Не чаще раза в 30 с, иначе получаем тот же шторм вызовов, что и раньше. */
static int ensure_sets_throttled(const susanin_config *c)
{
    static time_t last;
    time_t now = time(NULL);
    if (last && now - last < 30)
        return -1;
    last = now;
    if (!c)
        return -1;
    return run_script(c, "sets", NULL);
}

int backend_ipset_add_port(const susanin_config *c, int proto_udp, int phase_ok,
                           const char *ip, int port, int ttl)
{
    char *argv[8];
    char name[64], t[32], val[80];
    set_name(name, sizeof(name), proto_udp, phase_ok);
    backend_ipset_value(c, ip, port, proto_udp, val, sizeof(val));
    /* В обычном режиме наборы hash:ip — значение с ':' или ',' (остаток от
     * port-aware) невалидно и роняет весь `ipset restore`; после рестарта из-за
     * такой строки не восстанавливался весь кэш. */
    if (!(c && c->port_aware) && (!val[0] || strchr(val, ':') || strchr(val, ','))) {
        slogf(SL_DEBUG, "ipset: пропускаю невалидное значение '%s' (%s)", val, name);
        return -1;
    }
    if (g_bt_depth > 0 && bt_cmd("add %s %s timeout %d\n", name, val, ipset_ttl(ttl)) == 0)
        return 0;
    snprintf(t, sizeof(t), "%d", ipset_ttl(ttl));
    argv[0] = (char *)tool_ipset();
    argv[1] = "-exist";
    argv[2] = "add";
    argv[3] = name;
    argv[4] = val;
    argv[5] = "timeout";
    argv[6] = t;
    argv[7] = NULL;
    {
        int rc = run_argv(argv);
        if (rc != 0) {
            /* Набора нет (fail-open/NDM снёс) — пересоздаём и пробуем ещё раз. */
            if (ensure_sets_throttled(c) == 0)
                rc = run_argv(argv);
        }
        return rc;
    }
}

int backend_ipset_del_port(const susanin_config *c, int proto_udp, int phase_ok,
                           const char *ip, int port)
{
    char *argv[6];
    char name[64], val[80];
    set_name(name, sizeof(name), proto_udp, phase_ok);
    backend_ipset_value(c, ip, port, proto_udp, val, sizeof(val));
    if (!(c && c->port_aware) && (!val[0] || strchr(val, ':') || strchr(val, ',')))
        return -1;              /* см. комментарий в backend_ipset_add_port */
    if (g_bt_depth > 0 && bt_cmd("del %s %s\n", name, val) == 0)
        return 0;
    argv[0] = (char *)tool_ipset();
    argv[1] = "-exist";
    argv[2] = "del";
    argv[3] = name;
    argv[4] = val;
    argv[5] = NULL;
    return run_argv(argv);
}

int backend_ipset_add(const susanin_config *c, int proto_udp, int phase_ok,
                      const char *ip, int ttl)
{
    return backend_ipset_add_port(c, proto_udp, phase_ok, ip, 0, ttl);
}

int backend_is_our_xray_cmdline(const char *cmdline)
{
    if (!cmdline || !*cmdline)
        return 0;
    return strstr(cmdline, "xray") && strstr(cmdline, "-config") &&
           strstr(cmdline, "xray-tproxy.json");
}

/* Пины по адресу: см. backend.h. Одиночный адрес для hash:net — валидный /32. */
int backend_ok_pin_add(const susanin_config *c, const char *ip, int ttl)
{
    if (c && c->port_aware)
        return backend_net_add(c, ip, ttl);
    backend_ipset_add(c, 0, 1, ip, ttl);
    backend_ipset_add(c, 1, 1, ip, ttl);
    return 0;
}

int backend_ok_pin_del(const susanin_config *c, const char *ip)
{
    if (c && c->port_aware)
        return backend_net_del(c, ip);
    backend_ipset_del(c, 0, 1, ip);
    backend_ipset_del(c, 1, 1, ip);
    return 0;
}

int backend_ipset_del(const susanin_config *c, int proto_udp, int phase_ok,
                      const char *ip)
{
    return backend_ipset_del_port(c, proto_udp, phase_ok, ip, 0);
}

int backend_ipset_flush(const susanin_config *c)
{
    char *argv[4];
    const char *proto[2] = { "tcp", "udp" };
    const char *ph[2] = { "test", "ok" };
    int p, s;
    (void)c;
    for (p = 0; p < 2; p++) {
        for (s = 0; s < 2; s++) {
            char name[64];
            snprintf(name, sizeof(name), "susanin_%s_%s", ph[p], proto[s]);
            argv[0] = (char *)tool_ipset();
            argv[1] = "flush";
            argv[2] = name;
            argv[3] = NULL;
            run_argv(argv);
        }
    }
    /* forced CIDR set (vpn_always) — must also flush on fail-open */
    argv[0] = (char *)tool_ipset();
    argv[1] = "flush";
    argv[2] = (char *)"susanin_ok_net";
    argv[3] = NULL;
    run_argv(argv);
    /* always-direct set (vpn_never) */
    argv[0] = (char *)tool_ipset();
    argv[1] = "flush";
    argv[2] = (char *)"susanin_never";
    argv[3] = NULL;
    run_argv(argv);
    return 0;
}

int backend_set_add(const susanin_config *c, const char *set, const char *val,
                    int ttl)
{
    char *argv[8];
    char t[32];
    (void)c;
    if (g_bt_depth > 0 && bt_cmd("add %s %s timeout %d\n", set, val, ipset_ttl(ttl)) == 0)
        return 0;
    snprintf(t, sizeof(t), "%d", ipset_ttl(ttl));
    argv[0] = (char *)tool_ipset();
    argv[1] = "-exist";
    argv[2] = "add";
    argv[3] = (char *)set;
    argv[4] = (char *)val;
    argv[5] = "timeout";
    argv[6] = t;
    argv[7] = NULL;
    return run_argv(argv);
}

int backend_set_del(const susanin_config *c, const char *set, const char *val)
{
    char *argv[6];
    (void)c;
    if (g_bt_depth > 0 && bt_cmd("del %s %s\n", set, val) == 0)
        return 0;
    argv[0] = (char *)tool_ipset();
    argv[1] = "-exist";
    argv[2] = "del";
    argv[3] = (char *)set;
    argv[4] = (char *)val;
    argv[5] = NULL;
    return run_argv(argv);
}

int backend_set_test(const susanin_config *c, const char *set, const char *val)
{
    char *argv[5];
    (void)c;
    argv[0] = (char *)tool_ipset();
    argv[1] = "test";
    argv[2] = (char *)set;
    argv[3] = (char *)val;
    argv[4] = NULL;
    return run_argv(argv);          /* 0 = присутствует */
}

int backend_net_add(const susanin_config *c, const char *cidr, int ttl)
{
    char *argv[8];
    char t[32];
    (void)c;
    if (g_bt_depth > 0 && bt_cmd("add susanin_ok_net %s timeout %d\n", cidr, ipset_ttl(ttl)) == 0)
        return 0;
    snprintf(t, sizeof(t), "%d", ipset_ttl(ttl));
    argv[0] = (char *)tool_ipset();
    argv[1] = "-exist";
    argv[2] = "add";
    argv[3] = (char *)"susanin_ok_net";
    argv[4] = (char *)cidr;
    argv[5] = "timeout";
    argv[6] = t;
    argv[7] = NULL;
    return run_argv(argv);
}

int backend_net_del(const susanin_config *c, const char *cidr)
{
    char *argv[6];
    (void)c;
    if (g_bt_depth > 0 && bt_cmd("del susanin_ok_net %s\n", cidr) == 0)
        return 0;
    argv[0] = (char *)tool_ipset();
    argv[1] = "-exist";
    argv[2] = "del";
    argv[3] = (char *)"susanin_ok_net";
    argv[4] = (char *)cidr;
    argv[5] = NULL;
    return run_argv(argv);
}

int backend_ct_delete(const ct_flow *f)
{
    char *argv[13];
    char sport[16], dport[16];
    if (!f)
        return -1;
    if (f->l4proto != 6 && f->l4proto != 17)
        return 0;
    snprintf(sport, sizeof(sport), "%u", f->sport);
    snprintf(dport, sizeof(dport), "%u", f->dport);
    argv[0] = (char *)tool_conntrack();
    argv[1] = "-D";
    argv[2] = "-p";
    argv[3] = (char *)f->proto;
    argv[4] = "-s";
    argv[5] = (char *)f->src;
    argv[6] = "-d";
    argv[7] = (char *)f->dst;
    argv[8] = "--sport";
    argv[9] = sport;
    argv[10] = "--dport";
    argv[11] = dport;
    argv[12] = NULL;
    return run_argv(argv);
}
