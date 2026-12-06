# Эксплуатация на GP6

Параметры подключения к Ranger Admin, обновления политик и Kerberos задаются на координаторе Greenplum. Состояние воркера и очереди Kafka доступно через `SELECT gp_pdp_dsm_status()`. [Настройка DSM и диагностика](../../greenplum/dsm-runtime/README.md) · [Проверка аудита](../../greenplum/dsm-runtime/kerberos/verify_kafka.py)

## Именованные файлы Ranger

Исторические команды сервера Go и проверки `RangerLocalFolderPolicySource` сохранены в предыдущей ревизии. [Описание источников файлов](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/docs/users/operations.md#именованные-файлы-ranger)
