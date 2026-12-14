# Локальные определения для приёмки

`seed-servicedef.json` воспроизводит serviceDef лабораторного `gp/seed-ranger.ps1`. `seed-rights.json` явно задаёт SELECT/INSERT для table, поскольку в определении нет `accessTypeRestrictions`. Учётные данные, рабочие политики и текущие пользователи лаборатории не переносятся.

`branched-servicedef.json` задаёт другую иерархию и четыре искусственных права. Встроенные ограничения задают пары relation→read_row/append_row, routine→run и storage→allocate. `invalid-rights.json` намеренно пытается назначить relation право run и должен быть отклонён до Java.

[Команды Docker и свой файл](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/docs/users/service-definition.md) · [Происхождение и строгая проверка](https://github.com/mmarti42/port/blob/2af2d8db4eb88c68a6dc1bdaca3d241325d551a2/docs/agents/service-definition.md)

Текущий формат публикует отдельные `runs/run-…` через атомарный ACCEPTED.json. Публичный `-verify` восстанавливает полный корпус из проекции определения и матрицы, заново выполняет настоящий Java HTTP и оба Go HTTP-повтора. Старый verification.json описывает первоначальное измерение до исправления публикации и standalone verify. Для регрессии используйте `servicedef-regression` в том же Docker-образе.
