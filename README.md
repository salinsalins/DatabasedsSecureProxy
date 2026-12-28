# DatabasedsSecureProxy

Стек развёрнут в `/opt/tango-secure-proxy/` (ветка `wip/ds-registrar-gateway`, коммиты `5421b26`, `c7949e2`, `7568d65`), сквозная работа подтверждена на `Starter`, `TangoTest`, `jive`, `atkpanel` и `astor`.

## Что сделано

- **Восстановлен обратный поток ретранслятора БД (`5421b26`):** в `ior_gateway/server_agent.py` добавлен метод `NodeServerAgent._db2ds` (читает GIOP-фреймы через `read_giop_frame` и переписывает `IOR:` через `rewrite_giop_ior_strings` на `127.0.0.1:11003`) и исправлена проверка `if ep and ep[0]:` в `extract_db_export_device_route`, чтобы пустой кортеж `(None, None, None)` не считался маршрутом.
- **Открыта регистрация свойств для `CN=ds-registrar` (`c7949e2`):** в `security.py` добавлена команда `DbDeleteDeviceProperty` в белый список роли `ds-registrar`.
- **Исправлено переписывание `IOR:` при экспорте (`7568d65`):** в `_rewrite_export_giop_bytes` добавлено имя `rewrite_giop_ior_strings`, благодаря чему `DataBaseds` сохраняет в таблице `device` внешний адрес шлюза `localhost:12000` вместо локального порта device server.
- **Переведено на штатные `systemd`-юниты и `nftables`:** код и сертификаты (`ca/ca.crt`, `jive-readonly`, `tango-admin`) развёрнуты в `/opt/tango-secure-proxy/` с владельцем `tango-proxy:tango-proxy`, временные `dev.conf` удалены, созданы юниты `tango-client-agent@jive-readonly` (`11001`) и `tango-client-agent@tango-admin` (`11002`), а порт `11002` закрыт правилом `meta skgid 1001` (группа `tango-admin`) в `/etc/nftables.conf`.

## Как работает подключение клиентов

- **Чтение (`CN=jive-readonly`):** клиент запускается с `TANGO_HOST=127.0.0.1:11001` (`tango-client-agent@jive-readonly`). Агент устанавливает mTLS-соединение с `127.0.0.1:10001` (`tango-secure-proxy.service`, SNI `tango-secure-proxy`), где сервер пропускает команды чтения и режет запись (проверено: `DbDeleteDeviceProperty` даёт `DENIED cmd='DbDeleteDeviceProperty' for CN='jive-readonly'`).
- **Запись и управление (`CN=tango-admin`):** клиент (`jive`, `atkpanel`, `astor`) запускается через `sg tango-admin -c 'TANGO_HOST=127.0.0.1:11002 ...'`. Цепочка `inet tango_guard lo_guard` пропускает на `11002` только `UID 0` и `GID 1001` (`tango-admin`) по IPv4 и IPv6, остальным отдаёт `tcp reset`; дальше трафик идёт по mTLS с сертификатом `tango-admin`.
- **Обращения к устройствам:** в ответах БД `client_agent.py` переписывает `IOR:` (`localhost:12000`) на локальный mTLS-туннель до `127.0.0.1:12000` (`tango-ds-gateway.service`), который по `object_key` из `/var/lib/tango-ds-gateway/routes.json` проксирует вызов на реальный сокет device server.

## Как работает подключение серверов

- **Регистрация через ретранслятор БД:** `tango-starter.service` (и запущенный им `TangoTest`) работают с `TANGO_HOST=127.0.0.1:11003` (`tango-ds-gateway.service`). Шлюз подключается к `127.0.0.1:10001` по mTLS с узкой ролью `CN=ds-registrar` (прямой доступ к `DataBaseds` на `10000` закрыт в `nftables` для всех, кроме `UID 0` и `999`).
- **Экспорт и таблица маршрутов:** при перехвате `DbExportDevice` шлюз записывает пару `object_key -> (host, port)` в `/var/lib/tango-ds-gateway/routes.json` (`127.0.0.1:45679` для `Starter`, динамический порт `192.168.111.103:<port>` для `TangoTest`) и подменяет `IOR:` в запросе к БД на `localhost:12000`.
- **Ответы БД к серверу:** метод `NodeServerAgent._db2ds` переписывает `IOR:` в ответах БД обратно на `127.0.0.1:11003`, удерживая все последующие вызовы device server к базе внутри ретранслятора.

## Резюме и схема работы (ветка `wip/ds-registrar-gateway`)

- **Контроль доступа (`tango-secure-proxy`, порт `10001`, SNI `tango-secure-proxy`)**: проксирует mTLS-соединения к `DataBaseds` (`10000`). Для `CN=ds-registrar` разрешены операции регистрации и обслуживания атрибутов (`DbExportDevice`, `DbUnExportDevice`, `DbUnExportServer`, `DbPutDeviceAttributeProperty2`, `DbDeleteDeviceAttributeProperty`, `DbDeleteAllDeviceAttributeProperty`, `DbDeleteDeviceProperty`).
- **Шлюз узла (`tango-ds-gateway`, mTLS `0.0.0.0:12000`, `public=localhost:12000`, `db_relay=127.0.0.1:11003`)**: переписывает IOR при `DbExportDevice`, извлекает реальное имя устройства из тела GIOP-запроса и заменяет прежний `object_key` того же устройства 1-в-1 в `/var/lib/tango-ds-gateway/routes.json`. Индекс соответствия сохраняется в `/var/lib/tango-ds-gateway/routes.devices.json` и переживает перезапуск шлюза.
- **Клиентские агенты и `nftables`**: `tango-client-agent@jive-readonly` (`127.0.0.1:11001`, `CN=jive-readonly`) и `tango-client-agent@tango-admin` (`127.0.0.1:11002`, `CN=tango-admin`) изолированы цепочкой `lo_guard` таблицы `inet tango_guard`. Прямой доступ к `10000`, `45678`, `45679` разрешён только UID `0` и `999`, к `11002` — только UID `0` и GID `1001` (`tango-admin`).
- **Серверы узла (`tango-starter`)**: работают через `TANGO_HOST=localhost:11003` (`127.0.0.1:45679`) и обслуживают `Starter`, `PicoPyServer/1` и `TangoTest/test`.
- **Мультиплексирование GIOP (`handle_mtls_client`)**: каждый `GIOP_MSG_REQUEST` внутри одного mTLS-соединения маршрутизируется по своему `object_key` к нужному локальному порту сервера, а ответы возвращаются в общий клиентский сокет под `client_write_lock` (устраняет `OBJECT_NOT_EXIST` при переиспользовании TCP-соединений в Java ORB / Jive / Astor).
