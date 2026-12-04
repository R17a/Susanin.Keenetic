#define _GNU_SOURCE
#include "config.h"
#include "conntrack.h"
#include "backend.h"
#include "discover.h"
#include "engine.h"
#include "log.h"
#include "ops.h"
#include "version.h"
#include "web.h"
#include "ay_install.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static const char *cfg_path(void)
{
    const char *p = getenv("SUSANIN_CONF");
    return p && *p ? p : "/opt/susanin/etc/susanin.conf";
}

static void usage(void)
{
    printf(
        "susanin-agent %s\n"
        "Usage:\n"
        "  susanin-agent version\n"
        "  susanin-agent config show\n"
        "  susanin-agent config set <key> <value>\n"
        "  susanin-agent config sync [--dry-run]   (дописать отсутствующие ключи\n"
        "                                            действующими дефолтами)\n"
        "  susanin-agent config check            (значения, которые код прочтёт\n"
        "                                            иначе, чем задумано)\n"
        "  susanin-agent discover\n"
        "  susanin-agent ct-scan\n"
        "  susanin-agent datapath {up|down|p5|p5-down|dns-lan-up|dns-lan-down|dns-lan-status|status|flush|add|del}\n"
        "  susanin-agent run\n"
        "  susanin-agent web\n"
        "  susanin-agent status\n"
        "  susanin-agent setup\n"
        "  susanin-agent apply [--dry-run]\n"
        "  susanin-agent install\n"
        "  susanin-agent uninstall\n"
        "  susanin-agent reset <ip|domain>   (forget — синоним)\n"
        "  susanin-agent why <ip|domain>     (почему адрес идёт так: списки/наборы/кэш)\n"
        "  susanin-agent dnsprobe <домен> [сервер] [порт]  (проверка форвардера dns_lan)\n"
        "  susanin-agent ay-install run     (установка AY на сервер: параметры — в\n"
        "                                    var/ay-install/request, пишет веб-панель)\n"
        "  susanin-agent ay-install status  (JSON состояния установки AY)\n"
        "  susanin-agent diag errors         (ERROR/WARN из лога агента)\n",
        SUSANIN_VERSION);
}

/* Путь лога агента (тот же, что отдаёт веб-панель). Переопределяется
 * переменной SUSANIN_LOG — нужно тестам и нестандартным установкам. */
#define SUSANIN_LOG_PATH "/opt/susanin/var/susanin.log"

static const char *log_path(void)
{
    const char *p = getenv("SUSANIN_LOG");
    return p && *p ? p : SUSANIN_LOG_PATH;
}

/* diag errors — строки ERROR/WARN из лога: то, что нужно в отчёте тестера.
 * Раньше команда отвечала «not implemented yet (Phase 7)», хотя её вызывает
 * tools/report.sh (замечание внешнего ревью). */
static int cmd_diag_errors(void)
{
    const char *path = log_path();
    FILE *f = fopen(path, "r");
    char line[1024];
    int n = 0;

    if (!f) {
        printf("diag errors: лог недоступен (%s). При disk_mode=soft лог не ведётся.\n",
               path);
        return 0;
    }
    printf("=== ERROR/WARN из %s ===\n", path);
    while (fgets(line, sizeof(line), f)) {
        if (strstr(line, "ERROR") || strstr(line, "WARN")) {
            fputs(line, stdout);
            n++;
        }
    }
    fclose(f);
    printf("=== строк ERROR/WARN: %d ===\n", n);
    return 0;
}

static int print_flow(void *ud, const ct_flow *f)
{
    (void)ud;
    printf("%-4s %-12s %s:%u->%s:%u op=%lu rp=%lu ob=%lu rb=%lu mark=0x%lx%s%s\n",
           f->proto, f->tcp_state, f->src, f->sport, f->dst, f->dport,
           f->op, f->rp, f->ob, f->rb, f->ctmark,
           f->has_reply ? "" : " NOREPLY", f->fastnat ? " FASTNAT" : "");
    return 0;
}

static int cmd_ct_scan(void)
{
    int n = conntrack_scan("/proc/net/nf_conntrack", print_flow, NULL);
    if (n < 0) {
        fprintf(stderr, "cannot read /proc/net/nf_conntrack\n");
        return 1;
    }
    printf("%d flows\n", n);
    return 0;
}

static int cmd_datapath(int argc, char **argv)
{
    const char *script = "/opt/susanin/tools/datapath.sh";
    char *newargv[16];
    int n = 0, i;

    if (argc < 3) {
        fprintf(stderr, "usage: susanin-agent datapath {up|down|p5|p5-down|dns-lan-up|dns-lan-down|dns-lan-status|status|flush|add <ip> <tcp|udp> <test|ok>|del <ip> <tcp|udp>}\n");
        return 2;
    }
    newargv[n++] = (char *)script;
    for (i = 2; i < argc && n < 15; i++)
        newargv[n++] = argv[i];
    newargv[n] = NULL;
    execv(script, newargv);
    fprintf(stderr, "cannot exec %s\n", script);
    return 1;
}

int main(int argc, char **argv)
{
    susanin_config cfg;
    susanin_discovery disc;
    const char *cmd = argc > 1 ? argv[1] : "help";

    if (!strcmp(cmd, "version")) {
        printf("%s\n", SUSANIN_VERSION);
        return 0;
    }
    if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
        usage();
        return 0;
    }

    if (config_load(cfg_path(), &cfg) != 0) {
        fprintf(stderr, "warning: cannot read config %s; using defaults\n", cfg_path());
        config_set_defaults(&cfg);
    }

    /* r7.1: локальное время в логах (tz=POSIX, напр. IST-8). Пусто = как есть. */
    if (cfg.tz[0]) {
        setenv("TZ", cfg.tz, 1);
        tzset();
    }

    if (!strcmp(cmd, "config")) {
        if (argc > 2 && !strcmp(argv[2], "show")) {
            config_print(&cfg);
            return 0;
        }
        if (argc > 4 && !strcmp(argv[2], "set")) {
            susanin_config after;
            int i, unkn = 0;

            if (config_file_set(cfg_path(), argv[3], argv[4], 1) != 0) {
                fprintf(stderr, "config set: не удалось записать %s "
                                "(имя ключа — [a-z0-9_], значение — без переводов строк)\n",
                        argv[3]);
                return 2;
            }
            printf("%s=%s\n", argv[3], argv[4]);
            /* Строка записана — но неизвестно, читает ли её агент. Ключ с
             * опечаткой выглядит настройкой и игнорируется молча; молчать об
             * этом после явной команды оператора нельзя. */
            if (config_load(cfg_path(), &after) == 0) {
                for (i = 0; i < after.n_unknown_keys && i < CFG_MAX_BAD_VALUES; i++)
                    if (!strcmp(after.unknown_keys[i], argv[3]))
                        unkn = 1;
            }
            if (unkn) {
                fprintf(stderr, "config set: ВНИМАНИЕ — ключ «%s» агентом не "
                                "распознан: он записан, но ни на что не влияет "
                                "(проверьте имя; susanin-agent config check)\n",
                        argv[3]);
                return 1;
            }
            return 0;
        }
        if (argc > 2 && !strcmp(argv[2], "sync")) {
            int dry = 0, n, sk = 0;
            /* Не «всё, что не --dry-run, значит запись»: опечатка в третьем
             * аргументе не должна молча менять конфиг на рабочем роутере. */
            if (argc > 3) {
                if (strcmp(argv[3], "--dry-run")) {
                    fprintf(stderr, "config sync: непонятный аргумент '%s' "
                                    "(ожидается --dry-run)\n", argv[3]);
                    return 2;
                }
                dry = 1;
            }
            if (access(cfg_path(), R_OK) != 0) {
                fprintf(stderr, "config sync: нет файла %s — создавать не буду\n",
                        cfg_path());
                return 2;
            }
            n = config_sync(cfg_path(), dry, &sk);
            if (n < 0) {
                fprintf(stderr, "config sync: не удалось обновить %s\n", cfg_path());
                return 1;
            }
            if (dry)
                printf("# config sync: не хватает %d ключ(ов) — выше то, что добавилось бы\n", n);
            else
                printf("config sync: добавлено %d ключ(ов)\n", n);
            if (sk > 0)
                printf("config sync: пропущено %d ключ(ей) пресета precision "
                       "(их дописывать нельзя — пресет перестанет действовать)\n", sk);
            return 0;
        }
        if (argc > 2 && !strcmp(argv[2], "check")) {
            susanin_config cc;
            char prob[2048];
            int n;

            if (access(cfg_path(), R_OK) != 0) {
                fprintf(stderr, "config check: нет файла %s\n", cfg_path());
                return 2;
            }
            /* Перечитываем сами: общий путь выше при неудаче молча берёт
             * дефолты, а «проверка конфига» на дефолтах вместо конфига
             * сказала бы ровно ничего полезного. */
            if (config_load(cfg_path(), &cc) != 0) {
                fprintf(stderr, "config check: %s не разбирается\n", cfg_path());
                return 1;
            }
            n = config_validate(&cc, prob, sizeof(prob));
            if (n == 0) {
                printf("config check: %s — замечаний нет\n", cfg_path());
                return 0;
            }
            printf("config check: %s — проблем: %d\n%s", cfg_path(), n, prob);
            return 1;
        }
        usage();
        return 2;
    }

    if (!strcmp(cmd, "discover")) {
        discover_defaults(&disc, &cfg);
        discover_print(&disc);
        return 0;
    }

    if (!strcmp(cmd, "ct-scan"))
        return cmd_ct_scan();

    if (!strcmp(cmd, "datapath"))
        return cmd_datapath(argc, argv);

    if (!strcmp(cmd, "run")) {
        slog_init(cfg.log_level);
        return engine_run(&cfg, cfg_path());
    }

    if (!strcmp(cmd, "web"))
        return web_run(&cfg);

    if (!strcmp(cmd, "setup"))
        return ops_setup(&cfg, cfg_path(), argc, argv);

    if (!strcmp(cmd, "status"))
        return ops_status(&cfg, cfg_path());

    if (!strcmp(cmd, "dnsprobe")) {
        const char *nm = argc > 2 ? argv[2] : "";
        const char *srv = argc > 3 ? argv[3] : "127.0.0.1";
        /* без сервера — наш форвардер (5399), с сервером — обычный 53. */
        int port = argc > 4 ? atoi(argv[4]) : (argc > 3 ? 53 : 5399);
        return ops_dnsprobe(&cfg, nm, srv, port, 0);
    }

    /* Установка серверной части AY по SSH: запускает её веб-панель, но
     * команда доступна и вручную (параметры — в var/ay-install/request). */
    if (!strcmp(cmd, "ay-install")) {
        const char *sub = argc > 2 ? argv[2] : "";
        if (!strcmp(sub, "run"))
            return ayi_run();
        if (!strcmp(sub, "status"))
            return ayi_print_status();
        fprintf(stderr, "usage: susanin-agent ay-install {run|status}\n");
        return 2;
    }

    if (!strcmp(cmd, "apply")) {
        int dry = argc > 2 && !strcmp(argv[2], "--dry-run");
        return ops_apply(&cfg, cfg_path(), dry);
    }

    if (!strcmp(cmd, "install"))
        return ops_setup(&cfg, cfg_path(), argc, argv);

    /* reset <ip|domain> — сброс из кэша/ipsets/conntrack (forget — синоним). */
    if (!strcmp(cmd, "reset") || !strcmp(cmd, "forget"))
        return ops_reset(&cfg, argc > 2 ? argv[2] : NULL);

    /* why <ip|domain> — диагностика маршрутизации адреса. */
    if (!strcmp(cmd, "why"))
        return ops_why(&cfg, argc > 2 ? argv[2] : NULL);

    if (!strcmp(cmd, "uninstall")) {
        printf("removing Susanin.Keenetic data plane ...\n");
        backend_teardown(&cfg);
        return 0;
    }

    if (!strcmp(cmd, "diag")) {
        const char *sub = argc > 2 ? argv[2] : "";
        if (!strcmp(sub, "errors"))
            return cmd_diag_errors();
        fprintf(stderr, "usage: susanin-agent diag errors\n");
        return 2;
    }

    usage();
    return 2;
}
