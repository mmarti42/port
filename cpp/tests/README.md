# Сверка C++ с Java PDP без Docker

Скрипт `verify.sh` использует реальный движок Apache Ranger 2.9.0. Для каждого набора политик и запросов он сравнивает решения Java с C++ в двух режимах. Тестовая программа `ranger-engine-probe` загружает снимок из JSON или восстанавливает его после компиляции. Полная команда запускает также проверки календарей, преобразования имён и встраивания движка.

## Подготовка на Linux

Выполняйте команды из корня репозитория. Для сборки нужны [зависимости C++](../README.md). Для сверки требуются OpenJDK 17 с `java` и `javac` в `PATH`, Python 3 и `sha256sum`. Полная сверка включает внутреннее состояние регулярных выражений JDK и границы переходов часовых поясов. Для её воспроизведения используйте версию эталона OpenJDK **17.0.21+9** с tzdata **2026e**. C++ получает закреплённую базу часовых поясов из репозитория.

```sh
cmake -S cpp -B out/native -DCMAKE_BUILD_TYPE=Release -DRANGER_BUILD_SCHEDULE_PROBE=ON
cmake --build out/native --parallel 2
```

Если установлено несколько JDK, выберите эталонный перед запуском. Подставьте его локальный путь и проверьте версию.

```sh
export JAVA_HOME=/opt/jdk-17.0.21+9
export PATH="$JAVA_HOME/bin:$PATH"
java -version
```

Для Java возьмите целиком каталог `ews/webapp/WEB-INF/lib` из дистрибутива Ranger Admin 2.9.0. Достаточно распакованного дистрибутива. Сам Ranger Admin и кластер Greenplum для сверки не требуются. Укажите путь к каталогу и подготовьте четыре тестовые библиотеки из Maven Central.

```sh
export RANGER_ADMIN_LIB=/opt/ranger/ranger-2.9.0-admin/ews/webapp/WEB-INF/lib
export RANGER_PARITY_LIB="$PWD/out/ranger-parity-lib"
mkdir -p "$RANGER_PARITY_LIB"
for artifact in \
    junit/junit/4.13.2/junit-4.13.2.jar \
    org/hamcrest/hamcrest-core/1.3/hamcrest-core-1.3.jar \
    org/mozilla/rhino/1.9.1/rhino-1.9.1.jar \
    org/mozilla/rhino-engine/1.9.1/rhino-engine-1.9.1.jar
do
    curl -fsSL "https://repo.maven.apache.org/maven2/$artifact" -o "$RANGER_PARITY_LIB/${artifact##*/}" || exit 1
done
```

JAR-файлы можно принести на тестовую машину заранее. Runner проверяет SHA-256 этих четырёх JAR, двух исходных классов Apache, оригинальных тестовых данных и архива часовых поясов. Rhino входит в окружение Java-эталона. Для применимого JavaScript в C++ проверяется `DENY` с причиной `JavaScript execution is disabled`.

Если уже собран эталон из проекта, вместо двух каталогов JAR можно указать `RANGER_ORACLE_HOME=/path/to/oracle` и снять `RANGER_ADMIN_LIB`. В каталоге эталона используются `classes/`, `resources/`, `lib/` и `jupiter.jar`.

## Запуск

Для короткой проверки сопоставления пользователей и групп запустите

```sh
RANGER_CPP_PARITY_SUITE=subjects sh cpp/tests/verify.sh out/native testdata/greenplum
```

Для полного прогона запустите

```sh
sh cpp/tests/verify.sh out/native testdata/greenplum
```

Первый аргумент `verify.sh` указывает каталог сборки с тестовыми программами, второй — каталог тестовых данных. В отчёте сверки строка `Mismatches: 0` означает, что все сравнения в этом наборе совпали. Скрипт возвращает ненулевой код при любом расхождении, ошибке запуска или повреждении проверяемых данных. Файлы текущего прогона создаются в отдельном временном каталоге и удаляются при выходе. Docker Compose вызывает тот же скрипт.
