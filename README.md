# TS — протокол TopSecret Proxy

[English](README.en.md)

**TS** — экспериментальный сетевой протокол. **TopSecret Proxy (TSP)** — его клиент-серверная реализация на C++17. Клиент поднимает локальный SOCKS5-прокси и передаёт трафик серверу по UDP. В транспорте используются шифрование и экспериментальные профили формата пакетов и передачи трафика.

**Статус: alpha.** Для тестирования в сетях, которыми вы владеете или управляете. Независимого аудита не было; версия не предназначена для эксплуатации в production. Перед запуском замените ключ из примера и ограничьте доступ к серверу: он слушает на всех IPv4-интерфейсах.

## Сборка и тесты

Нужны CMake 3.16+, компилятор C++17, заголовки Boost 1.75+ (включая Boost.JSON) и файлы разработки OpenSSL 1.1.1+. Первая alpha проверена на Windows x64 с MSVC, Boost 1.86 и OpenSSL 3. Если CMake не находит зависимости, укажите пути через `BOOST_ROOT` и `OPENSSL_ROOT_DIR`.

```sh
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --config Release
ctest --test-dir build -C Release --output-on-failure
```

При сборке через генератор Visual Studio список параметров покажет `build/Release/tsp.exe --help`. [Пример JSON](config.example.json) настраивает клиент для сервера на том же компьютере. Необязательный файл диапазонов IPv4 можно указать через `--ru-ips`; тесты используют синтетические данные.

## Лицензия

GNU Affero General Public License v3.0: [LICENSE](LICENSE). У Boost и OpenSSL собственные лицензии.
