# ClosedAI — TS / TopSecret Proxy

**Русский** | [English](README.en.md)

<a href="docs/architecture.md"><img src="assets/docs/ru-architecture.png" height="46" alt="Архитектура"></a>
<a href="docs/architecture.md#проверка-и-диагностика"><img src="assets/docs/ru-diagnostics.png" height="46" alt="Диагностика"></a>

**TSP** — экспериментальный клиент-серверный прокси на C++17. Приложение подключается к локальному SOCKS5; клиент передаёт запросы серверу по UDP, а сервер соединяется с целевым узлом. На Windows отдельный TUN-лаунчер может направлять IPv4 TCP/UDP в SOCKS5.

**Статус: alpha.** Только для тестов в принадлежащих вам или управляемых вами сетях. Независимого аудита не было; версия не предназначена для production. Замените примерный ключ на собственный общий ключ и ограничьте доступ к UDP-порту сервера: при запуске с настройками по умолчанию через CLI сервер слушает все IPv4-интерфейсы. См. [политику безопасности](SECURITY.md).

## Сборка и проверка

Нужны CMake 3.16+, компилятор C++17, Boost 1.75+ (включая Boost.JSON) и OpenSSL 1.1.1+ с файлами разработки. При необходимости задайте `BOOST_ROOT` и `OPENSSL_ROOT_DIR`.

```powershell
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

Для Visual Studio: `.\build\Release\tsp.exe --help`. CTest содержит `cli`, `stage1`, `stage3`. Результаты конкретного запуска смотрите в выводе CTest. Исторические результаты и незавершённые проверки — в [мастер-плане](MASTER_PLAN.md).

## Первый локальный запуск

Скопируйте [пример клиента](config.example.json) в `config.json`, задайте свой ключ и одинаковые порт и ключ на обеих сторонах. Пример рассчитан на сервер на той же машине. Не публикуйте конфигурацию с ключом.

```powershell
# Терминал 1: замените значение ключа своим
.\build\Release\tsp.exe --mode server --listen 127.0.0.1:4433 --key "YOUR_SHARED_KEY"
# Терминал 2: ключ в config.json должен совпадать
.\build\Release\tsp.exe --config .\config.json
```

Укажите приложению SOCKS5 `127.0.0.1:10800` (если не меняли порт). Для удалённого сервера укажите его адрес в `remote_ip` и настройте доступ к UDP-порту только для разрешённых клиентов. CLI переопределяет поля JSON. `--help` показывает параметры; `--log-level debug` увеличивает объём журналов. По умолчанию маршрутизация — `tunnel-all`; остальные режимы описаны в [архитектуре](docs/architecture.md).

## TUN на Windows x64

```powershell
.\windows\Install-TunDependencies.ps1
.\windows\Start-TspTun.ps1 -Config .\config.json -Check
# В PowerShell от администратора:
.\windows\Start-TspTun.ps1 -Config .\config.json
```

Для TUN нужен числовой нелокальный IPv4 сервера в `remote_ip`; пример с `127.0.0.1` не подходит. Установщик проверяет SHA-256 архивов tun2socks 2.6.0 и Wintun 0.14.1. `-Check` не меняет сеть. Остановка — `Ctrl+C`; DNS по умолчанию `1.1.1.1`, меняется через `-DnsServer`. IPv6 и более специфичные маршруты остаются вне TUN; это не kill switch и не гарантия защиты DNS от утечек. При смене маршрута до сервера перезапустите лаунчер после восстановления сети. Полный административный сетевой прогон остаётся отдельной проверкой.

## Где читать дальше

- [Путь одного пакета, конфигурация и диагностика](docs/architecture.md)
- [Мастер-план до beta](MASTER_PLAN.md)
- [Лицензия AGPL-3.0](LICENSE); Boost и OpenSSL имеют собственные лицензии.
