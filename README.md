## Задание 1

Устанавливаем naadu и jq:

```
┌──(deathpod㉿kali)-[~]
└─$ sudo apt install -y naabu jq
```

Запускаем naabu на домене example.com с выводом в .json файл:

```
┌──(deathpod㉿kali)-[~]
└─$ naabu -host example.com -json -o result.json
```

Импортируем этот файл в jq, фильтруя порты 80, 443, 8080:

```
┌──(deathpod㉿kali)-[~]
└─$ jq 'select(.port | IN(80,443,8080))' result.json 
{
  "host": "example.com",
  "ip": "172.66.147.243",
  "timestamp": "2026-06-14T10:52:25.502943983Z",
  "port": 8080,
  "protocol": "tcp",
  "tls": false
}
{
  "host": "example.com",
  "ip": "172.66.147.243",
  "timestamp": "2026-06-14T10:52:25.502943983Z",
  "port": 443,
  "protocol": "tcp",
  "tls": false
}
{
  "host": "example.com",
  "ip": "172.66.147.243",
  "timestamp": "2026-06-14T10:52:25.502943983Z",
  "port": 80,
  "protocol": "tcp",
  "tls": false
}
```

## Задание 2

Устанавливаем nuclei:

```
┌──(deathpod㉿kali)-[~]
└─$ sudo apt install -y nuclei
```

Создаём yaml файл с шаблоном:

```
id: phpinfo

info:
  name: PHPInfo Finder
  author: deathpod
  severity: info

requests:
  - method: GET
    path:
      - "{{BaseURL}}/phpinfo.php"

    matchers:
      - type: word
        words:
          - "PHP Version"
```

Разворачиваем тестовый сервис в docker и создаём в нем уязвимость:

```
┌──(deathpod㉿kali)-[~]
└─$ sudo docker run -d -p 8080:80 --name php-test php:apache

┌──(deathpod㉿kali)-[~]
└─$ sudo docker exec php-test bash -c 'echo "<?php phpinfo(); ?>" > /var/www/html/phpinfo.php'
```

Запускаем сканирование тестового docker с использованием шаблона:

```
┌──(deathpod㉿kali)-[~]
└─$ nuclei -target http://localhost:8080 -t phpinfo-detect.yaml 

                     __     _
   ____  __  _______/ /__  (_)
  / __ \/ / / / ___/ / _ \/ /
 / / / / /_/ / /__/ /  __/ /
/_/ /_/\__,_/\___/_/\___/_/   v3.8.0

                projectdiscovery.io

[WRN] Found 1 templates loaded with deprecated protocol syntax, update before v3 for continued support.
[INF] Current nuclei version: v3.8.0 (outdated)
[INF] Current nuclei-templates version: v10.4.4 (latest)
[INF] New templates added in latest release: 179
[INF] Templates loaded for current scan: 1
[WRN] Loading 1 unsigned templates for scan. Use with caution.
[INF] Targets loaded for current scan: 1
[phpinfo] [http] [info] http://localhost:8080/phpinfo.php
[INF] Scan completed in 6.543674ms. 1 matches found.
```

## Задание 3

# Вариант 1

Создаём пайплайн, разворачивая 2 тестовых сервиса в docker с уязвимостями и сканируем порты, проверяем порты на веб-сервис, проверяем уязвимости:

```
┌──(deathpod㉿kali)-[~]
└─$ nano pipeline.sh

#!/bin/bash

# Запуск тестовых контейнеров с уязвимостью
docker run -d -p 8080:80 --name web1 php:apache
docker exec web1 sh -c 'echo "<?php phpinfo(); ?>" > /var/www/html/phpinfo.php'

docker run -d -p 8081:80 --name web2 nginx:alpine
docker exec web2 sh -c 'echo "<h1>Hello</h1>" > /usr/share/nginx/html/index.html'

# Запускаем конвейер на localhost
echo ""
echo "Запускаем pipeline на localhost"

TARGET="localhost"

# Сканируем порты с выводом .json файл
naabu -host $TARGET -p 8080,8081 -json -silent -o test_ports.json

# Проверяем веб-сервисы и запускаем Nuclei
jq -r '.port' test_ports.json | while read port; do
    URL="http://${TARGET}:${port}"
    echo "Проверяем $URL"

    if curl -s -o /dev/null "$URL"; then
        echo " Веб-сервер работает"
        nuclei -target "$URL" -t phpinfo-detect.yaml -verbose
    fi
done

# Очистка контейнеров
sudo docker stop web1 web2 && docker rm web1 web2
```

Запускаем pipeline:

```
┌──(deathpod㉿deathpod)-[~]
└─$ sudo ./pipeline.sh    
a73ff063da193cf772e4b07a204a9437f79f33009812b1520778ee7dc82b6650
ae72fa59c95bd7a1c6d14f22ee56c51eda654878f4eb3b51a0cf8106fd0c3f1f

Запускаем pipeline на localhost
{"host":"localhost","ip":"127.0.0.1","timestamp":"2026-06-14T13:38:58.251534001Z","port":8081,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"127.0.0.1","timestamp":"2026-06-14T13:38:58.251571888Z","port":8080,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"::1","timestamp":"2026-06-14T13:38:58.251654344Z","port":8080,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"::1","timestamp":"2026-06-14T13:38:58.251585743Z","port":8081,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"127.0.0.1","timestamp":"2026-06-14T13:39:00.254228342Z","port":8081,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"127.0.0.1","timestamp":"2026-06-14T13:39:00.254252855Z","port":8080,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"::1","timestamp":"2026-06-14T13:39:00.254378326Z","port":8081,"protocol":"tcp","tls":false}
{"host":"localhost","ip":"::1","timestamp":"2026-06-14T13:39:00.25438043Z","port":8080,"protocol":"tcp","tls":false}
Проверяем http://localhost:8081
 Веб-сервер работает

                     __     _
   ____  __  _______/ /__  (_)
  / __ \/ / / / ___/ / _ \/ /
 / / / / /_/ / /__/ /  __/ /
/_/ /_/\__,_/\___/_/\___/_/   v3.8.0

                projectdiscovery.io

[INF] nuclei-templates are not installed, installing...
[INF] Successfully installed nuclei-templates at /root/.local/nuclei-templates
[url] got empty hostname for 8080 skipping ip selection
[url] got empty hostname for 8081 skipping ip selection
[url] got empty hostname for 8080 skipping ip selection
[INF] Supplied input was automatically deduplicated (1 removed).
[VER] Started metrics server at localhost:9092
[VER] Saved 1 templates to metadata cache
[WRN] Found 1 templates loaded with deprecated protocol syntax, update before v3 for continued support.
[INF] Current nuclei version: v3.8.0 (outdated)
[INF] Current nuclei-templates version: v10.4.4 (latest)
[WRN] Scan results upload to cloud is disabled.
[INF] New templates added in latest release: 179
[INF] Templates loaded for current scan: 1
[WRN] Loading 1 unsigned templates for scan. Use with caution.
[INF] Targets loaded for current scan: 3
[INF] Running httpx on input host
[INF] Found 0 URL from httpx
[VER] [phpinfo] Sent HTTP request to http://localhost:8081/phpinfo.php
[WRN] [phpinfo] Could not execute request for 8080: cause="no address found for host" chain="got err while executing https://8080/phpinfo.php"
[WRN] [phpinfo] Could not execute request for 8081: cause="no address found for host" chain="got err while executing https://8081/phpinfo.php"
[INF] Scan completed in 198.556906ms. No results found.
```

# Вариант 2

Редактируем pipeline под веб-сервис example.com:

```
#!/bin/bash

TARGET="example.com"
TIMESTAMP=$(date +%YY%mm%dd_%HH%MM%SS)

echo "Начало сканирования $TARGET"
echo "Время: $TIMESTAMP"

# Сканирование портов
echo "Сканирование портов 80, 443, 8080, 8443"
naabu -host $TARGET -p 80,443,8080,8443 -silent -json -o ports_${TIMESTAMP}.json

# Проверка открытых портов на веб-сервисы
echo "Проверка веб-сервисов на открытых портах"

# Извлекаем открытые порты из JSON и проверяем каждый
jq -r '.port' ports_${TIMESTAMP}.json | while read port; do
    echo "Проверяем порт $port"

    # Определяем протокол (HTTPS для 443, HTTP для остальных)
    if [ "$port" = "443" ] || [ "$port" = "8443" ]; then
        PROTO="https"
    else
        PROTO="http"
    fi

    URL="${PROTO}://${TARGET}:${port}"

    # Проверяем, отвечает ли веб-сервер
    if curl -s -o /dev/null -w "%{http_code}" --max-time 5 "$URL" | grep -q "200\|301\|302\|403"; then
        echo "Веб-сервер найден: $URL"
        echo "$URL" >> web_services_${TIMESTAMP}.txt
    else
        echo "Не веб-сервер"
    fi
done

# Запуск Nuclei на найденных веб-сервисах
echo "Поиск уязвимостей с Nuclei"

# Сканируем каждый найденный веб-сервис
if [ -f web_services_${TIMESTAMP}.txt ]; then
    while read url; do
        echo "Сканируем: $url"
        nuclei -target "$url" -t phpinfo-detect.yaml -j -o nuclei_${TIMESTAMP}.json 2>/dev/null
    done < web_services_${TIMESTAMP}.txt
else
    echo "Веб-сервисы не найдены"
fi
```

Проверяем вывод:

```
┌──(deathpod㉿deathpod)-[~]
└─$ sudo ./pipeline.sh
Начало сканирования example.com
Время: 20260614_101707
Сканирование портов 80, 443, 8080, 8443
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:07.9039089Z","port":8080,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:07.9042112Z","port":443,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:07.904338766Z","port":80,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:07.90452329Z","port":8443,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:09.906421041Z","port":80,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:09.906443524Z","port":8443,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:09.9064465Z","port":8080,"protocol":"tcp","tls":false}
{"host":"example.com","ip":"172.66.147.243","timestamp":"2026-06-14T14:17:09.906448864Z","port":443,"protocol":"tcp","tls":false}
Проверка веб-сервисов на открытых портах
Проверяем порт 80
Веб-сервер найден: http://example.com:80
Проверяем порт 8443
Не веб-сервер
Проверяем порт 8080
Не веб-сервер
Проверяем порт 443
Веб-сервер найден: https://example.com:443
Поиск уязвимостей с Nuclei
Сканируем: http://example.com:80
[WRN] Loading 1 unsigned templates for scan. Use with caution.
```

## Задание 4

Устанавливаем OpenVAS на Kali и выполняем скрипт конфигурации:

```
┌──(deathpod㉿deathpod)-[~]
└─$ sudo apt update && sudo apt dist-upgrade

┌──(deathpod㉿deathpod)-[~]
└─$ sudo apt install -y gvm

┌──(deathpod㉿deathpod)-[~]
└─$ sudo gvm-setup
```

Установка конфигурации заняла ~20 минут, фиды синхронизировались ~4 часа. Проверяем целосность установки и запускаем:

```
┌──(deathpod㉿deathpod)-[~]
└─$ sudo gvm-check-setup

┌──(deathpod㉿deathpod)-[~]
└─$ sudo gvm-start
```

Задаём таргет сканирования и создаём новый таск, где целью сканирования является таргет:

![Target](./image/image1.jpg)

![Task](./image/image2.jpg)

Результаты сканирования:

![CPE Inventory](./image/image3.jpg)

![Hostname Determenation Reporting](./image/image4.jpg)

![OS Detection Consolidation and Reporting](./image/image5.jpg)

![Tracerout](./image/image6.jpg)
