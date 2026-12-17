/* ay_install.h — установка службы Susanin.Keenetic.AY на удалённый сервер.
 *
 * Веб-панель просит поставить серверную часть AY на VPS по SSH: адрес:порт
 * (SSH), пароль root и, по желанию, установка в Docker. Работа долгая
 * (загрузка набора, apt/docker на сервере), поэтому HTTP-обработчик только
 * запускает отдельный процесс `susanin-agent ay-install run`, а панель
 * опрашивает состояние.
 *
 * Результат установки сразу применяется к роутеру: ay_server/ay_port/ay_key,
 * egress_type=ay и «Подключиться» (var/ay.desired), после чего агенту уходит
 * SIGHUP — панель просто перерисовывает поля и статус.
 */
#ifndef SUSANIN_AY_INSTALL_H
#define SUSANIN_AY_INSTALL_H

#include <stddef.h>

#include "config.h"

/* Каталог задач установки (переопределяется SUSANIN_AY_INSTALL_DIR — тесты). */
#define AYI_DIR_DEF "/opt/susanin/var/ay-install"

/* Разобрать «адрес:порт (SSH)»: host, host:2222, [::1]:22.
 * Порт по умолчанию 22. 0 — ок; иначе текст ошибки в err. */
int ayi_parse_target(const char *s, char *host, size_t hsz, int *port,
                     char *err, size_t esz);

/* Совпадает ли «сервер» из конфига (host или host:5004) с адресом установки.
 * Сравниваются только имена/адреса: порты отбрасываются, регистр не важен. */
int ayi_same_server(const char *a, const char *b);

/* Идёт ли установка сейчас (состояние running и процесс-исполнитель жив). */
int ayi_job_running(void);

/* Запустить установку из веб-панели. Проверяет занятость и повтор сервера
 * (cfg->ay_server), пишет запрос и запускает процесс-исполнитель.
 * 0 — запущено; <0 — ошибка (текст в err). */
int ayi_start(const susanin_config *cfg, const char *addr, const char *password,
              int docker, const char *lang, char *err, size_t esz);

/* То же с явной операцией: "install" (поставить на новый сервер),
 * "update" (переустановить набор на уже настроенном сервере — тот же адрес
 * разрешён, ключ и конфиг на сервере сохраняются) или "remove" (остановить
 * и удалить службу на сервере, на роутере отключить AY и очистить
 * ay_server/ay_key). Пусто/NULL = "install". */
int ayi_start_op(const susanin_config *cfg, const char *op, const char *addr,
                 const char *password, int docker, const char *lang,
                 char *err, size_t esz);

/* JSON состояния для GET /api/ay/install. 0 — ок. */
int ayi_status_json(char *buf, size_t cap);

/* Процесс-исполнитель (`susanin-agent ay-install run`). Возврат — код выхода. */
int ayi_run(void);

/* Напечатать JSON состояния в stdout (`susanin-agent ay-install status`). */
int ayi_print_status(void);

#endif /* SUSANIN_AY_INSTALL_H */
