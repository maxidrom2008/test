# План анализа прошивки GD32F450

## Актуальное продолжение: пустое поле NDTP MSG (2026-12-14)

Эта секция — журнал последней работы. Обновлять её после каждого существенного анализа, изменения скрипта, запуска Actions и изменения прошивки. Статический успех Actions не является доказательством работы на плате.

### Критическая актуальная поправка (2026-12-15)

**Текущая подтверждённая база NDTP-объекта для вызова 0x0804E2F0 — 0x20014EB8; MSG field — 0x20015496.** Прежние упоминания 0x2001F128 / 0x2001F706 ниже по историческим записям superseded: MOVW/MOVT в 0x0804DF12/0x0804DF1A не входят в CFG predecessor path к вызову NDTP task handler. При продолжении использовать только новую CFG-grounded базу, пока не появятся новые доказательства.

### Подтверждено по анализу и запускам до №97

- [x] Обработчик 0x0803EFxx переносит байт из 0x20014960 в поле объекта +0x5DE только при допустимом значении (верхняя граница 28); NDTP builder читает это поле. См. firmware-analysis/msg-empty-root-cause.md.
- [x] Найдены независимые записи в 0x20014960: 0x0802C80E (30), 0x0802C83A (7), 0x0803EB5A (7), 0x0803EF6E (31), 0x0803F06E (0), а также копирование байта из 0x20002C51 в 0x0805323E.
- [x] Подтверждено, что 0x20002C51 используется как индекс при выборе записи таблицы 0x0805C144; однако это не доказывает, что выбранный индекс попадает в проблемный NDTP-пакет.
- [x] Callback 0x08053224 читает 0x20002C51, записывает байт в 0x20014960 и передаёт управление 0x08032FD0.
- [x] Найден механизм косвенного вызова через BLX [R4+0x5C] в 0x080531DE; указатель callback найден в десяти записях таблиц около 0x0805C624.
- [x] Проверены кандидаты записей в поле +0x5C; по отчёту №97 не доказано, что конкретная запись устанавливает callback именно в объект, который использует 0x080531DE.
- [x] По переданному журналу запуски №89 (49342334715), №91 (49343337801), №93 (49352671707), №95 (49353143555), №97 (49359439382) завершались успешно. Это подтверждает выполнение статических скриптов, не runtime-путь.

### Последнее изменение этого сеанса

- [x] Добавлен firmware-analysis/trace_message_code_global.py — консервативный линейный Thumb XREF-проход для обращений к 0x20014960.
- [x] В .github/workflows/firmware-analysis.yml добавлен запуск скрипта и включение message-code-global-xrefs.md в artifact.
- [x] Commit скрипта: 3498970cc4445b8522a494d90cced872434bff2a.
- [x] Commit workflow: 5b8b31abe39a5bf92ea35cf20d42691d2b097022.
- [x] Actions run №112 / ID 49372697497 завершился success; все шаги job успешны, включая XREF, генерацию FIXED HEX и upload artifact.
- [x] Artifact gd32f450-analysis-report, ID 16800351926, существует; SHA-256 ZIP: b086f9092568a473ac0c76ee2e7cdfebc804c524c04dfd839d5fbf0148af59d3.

### Результат XREF run №112

Скрипт нашёл 13 статических обращений: 7 записей и 6 чтений. Адреса записей:

| Адрес | Инструкция | Примечание |
|---|---|---|
| 0x0802C80E | strb r1, [r0] | значение зависит от предыдущего кода |
| 0x0802C83A | strb r1, [r0] | значение зависит от предыдущего кода |
| 0x0803EB5A | strb r1, [r0] | значение зависит от предыдущего кода |
| 0x0803EF6E | strb r0, [r7] | известная запись маркера 31 по предыдущему анализу |
| 0x0803F06E | strb r0, [r7] | очистка/сброс по ветке |
| 0x0803F74E | strb r0, [r1] | значение зависит от контекста функции |
| 0x0805323E | strb r1, [r2] | копирование из 0x20002C51 подтверждено отдельным дизассемблированием |

Чтения найдены в 0x0803EF7C, 0x0803F018, 0x0803F060, 0x0803F2A8, 0x0803F350, 0x0803F47E.

Ограничение сканера: это линейное отслеживание констант, не CFG/data-flow-анализ. Список — доказуемые обращения для текущего алгоритма, но не гарантированно исчерпывающий XREF. Условия ветвления, runtime-порядок и последнее значение перед NDTP не установлены.

### Постоянное правило ведения проекта (подтверждено пользователем 2026-12-14)

- После каждого существенного шага обязательно обновлять этот PLAN.md в том же рабочем цикле, а не оставлять результаты только в переписке.
- Записывать дату, что именно проверено, фактические результаты и адреса/значения, какие файлы или скрипты изменены, commit SHA, Actions run/job/artifact IDs и ссылки, статус проверки, ограничения/неопределённости и следующий конкретный шаг.
- Отдельно маркировать подтверждённые факты, гипотезы и runtime-непроверенные предположения. Не повышать статус гипотезы без новых доказательств.
- Перед продолжением читать актуальный PLAN.md и начинать с незакрытых пунктов. После изменения плана перечитывать его и проверять, что запись действительно сохранена.
- Не считать успешный статический анализ или сборку HEX подтверждением работы на физическом устройстве. Явно фиксировать, изменялся ли HEX.
- Не завершать рабочий этап только сообщением в чате: сначала сохранить журнал в репозитории.

### Результаты callback-registration run №170 (2026-12-15)

- [x] Actions run №170 / ID `49589661008`, commit `125e8c549e4629acf66a95ac54b85fa72ba99555`, завершился `success`; job ID `152703217704`, все 26 основных шагов успешны.
- [x] Artifact `gd32f450-analysis-report`, ID `16903887042`, SHA-256 `060f1db1f20fbbdfe8638fbff52b7b75d1cdc6c9003bf6013c30146e02da48d2`, скачан как `gd32f450-analysis-run170.zip` и распакован в `/tmp/fw170`.
- [x] В `ndtp-callback-registration.md` подтверждены три прямых вызова callback-registration function `0x0804E714`: `0x0804CD48`, `0x0804CE02`, `0x0804CE78`. Для всех трёх требуется восстановить аргументы R1 (destination object) и R2 (callback table).
- [x] Entry `0x0804E714` принимает R1 в R4 и R2 в R5; при ветке регистрации callback загружает `[R5 + 12*index + 8]` и сохраняет указатель в `[R4+0x5C0]` по адресу store `0x0804E7E4`. Это подтверждённый generic callback setter; связь с NDTP object пока не доказана.
- [x] Установлено, что entry сначала читает global dispatch pointer `0x200160D0`; если он ненулевой, выполняет indirect `MOV PC,R0` в `0x0804E734`. Следовательно, runtime-путь может быть перенаправлен до обычного тела функции. В текущем artifact writer/значение этого global pointer не восстановлены.
- [x] Независимый CFG/data-flow отчёт `ndtp-targeted-cfg.md` подтвердил входной объект task handler: `0x0804E2F0` получает `R0=R4=0x20014EB8`; NDTP MSG byte остаётся `0x20015496`. Это подтверждает NDTP object identity для task-handler path, но само по себе не связывает setter `0x0804E714` с этим объектом.
- [x] `ndtp-object-callbacks.md` подтверждает вызов object callback из `[0x20014EB8+0x5C0]` по `0x0804B08C`, но статический список локальных stores к этому полю содержит несколько кандидатов, и происхождение конкретного runtime callback пока не доказано.
- [x] Исходный HEX не изменён; artifact содержит отдельный ранее существовавший FIXED HEX, это не исправление NDTP MSG и не runtime-проверка.
- [ ] Следующий шаг: добавить в callback trace точные instruction windows/CFG для трёх прямых callers `0x0804CD48/0x0804CE02/0x0804CE78`; восстановить R1/R2 на каждом callsite и установить, кто передаёт `0x20014EB8` и какую callback table.
- [ ] Параллельно проследить все stores в `0x200160D0` (включая значения из literal pools и computed stores), определить возможные indirect targets и их влияние на обход тела `0x0804E714`.


- [x] Скрипт `firmware-analysis/trace_ndtp_callback_registration.py` расширен: теперь печатает окна инструкций вокруг каждого прямого caller-а `0x0804E714` и контексты локальных stores через материализованный адрес `0x200160D0`. Commit: `0b6e2828e6dc02eeccb9e44e84603a71f1a1c36d`.
- [ ] Actions run после этого commit должен сформировать обновлённый `ndtp-callback-registration.md`; после завершения разобрать caller arguments и кандидаты writers, затем сохранить выводы здесь.
- [x] Actions run №194 / ID `49609587939` запущен на commit `0b6e2828e6dc02eeccb9e44e84603a71f1a1c36d`; на момент фиксации статус `queued`, conclusion отсутствует. Это ожидание workflow, не активная аналитическая работа; проверить run после завершения.
### Правило промежуточной фиксации при длительной работе (добавлено по просьбе пользователя 2026-12-15)

- Если один аналитический/инженерный этап реально занимает более 10 минут активной работы, до продолжения следующего крупного этапа подготовить промежуточную фиксацию: обновить PLAN.md, сохранить её в Git и передать пользователю короткий отчёт о сути, что установлено, что остаётся и где это записано.
- Порог 10 минут относится к активной содержательной работе (анализу бинарника, построению/отладке скрипта, разбору CFG/data-flow, анализу отчёта), а не к календарному времени ожидания GitHub Actions, очереди, выполнения workflow или скачивания artifact. Если идёт только ожидание Actions, не создавать искусственные промежуточные отчёты каждые 10 минут; достаточно записать run ID/статус в плане и проверить его после завершения.
- Если во время ожидания Actions параллельно выполняется существенный самостоятельный анализ, правило 10 минут применяется к этой активной работе.
- Промежуточный отчёт должен сохранять непрерывность расследования: цель этапа, проверенные входные данные/файлы, конкретные адреса и результаты, подтверждённые факты отдельно от гипотез, ошибки/ограничения, изменённые файлы и commit SHA, Actions run/job/artifact IDs и статусы, следующий конкретный шаг. Не выдавать гипотезу за причину и не заявлять об исправлении без проверки.
- Не дробить мелкие действия на формальные отчёты и не прерывать полезный непрерывный анализ ровно по таймеру: 10 минут — ориентир для безопасной передачи контекста при длительном этапе, а не требование спамить статусами. При естественной контрольной точке зафиксировать результат раньше, если это снижает риск потери контекста.
- Перед паузой/завершением сеанса оставить PLAN.md в состоянии, по которому другой исполнитель сможет продолжить без восстановления сути из истории чата.

### Результаты callback-registration run №170 (2026-12-15)

- [x] Actions run №170 / ID `49589661008` завершился `success`; job ID `152703217704`, все 28 шагов успешны. Анализируемый commit: `125e8c549e4629acf66a95ac54b85fa72ba99555`.
- [x] Artifact `gd32f450-analysis-report`, ID `16903887042`, SHA-256 `060f1db1f20fbbdfe8638fbff52b7b75d1cdc6c9003bf6013c30146e02da48d2`, скачан как `gd32f450-analysis-run170.zip`; отчёт `ndtp-callback-registration.md` изучен.
- [x] Функция регистрации callback имеет корректный entry `0x0804E714`; прямые caller-ы: `0x0804CD48`, `0x0804CE02`, `0x0804CE78`. Входной R1 сохраняется в R4; callback записывается в `[R4+0x5C0]` инструкцией `0x0804E7E4`.
- [x] Для callsite `0x0804CD48` установлены аргументы `R1=R5`, `R2=0x0805E1C0`, `R3=8`. Отдельный CFG/caller trace из artifact подтверждает, что родительская функция `0x0804CBB0` получает `R1=0x20014EB8` от tail-caller `0x0802DA5E`; в frame `0x0804CBB0..0x0804D0FE` R5 сохраняет этот указатель. Следовательно, на этом пути объект назначения callback — именно `0x20014EB8`, а поле `+0x5C0` находится по `0x20015478`. Это согласуется с доказанной базой NDTP builder и MSG `0x20015496`.
- [x] Сверка с отдельным table decode run №175 установила важную поправку: R3 в вызовах `0x0804E714` — это количество записей (8, 10 и 4), а не индекс. Три caller-а передают соответственно базы `0x0805E1C0` (8 записей), `0x0805E260` (10 записей) и `0x0805E3B4` (4 записи). Индекс выбирается динамически из состояния объекта; функция использует stride `0x14`, а callback берётся из `[table + dynamic_index*0x14 + 8]` только на ветке регистрации `0x0804E7D6..0x0804E7E4`. Поэтому `0x0804AF73` — кандидат из записи index 0 таблицы `0x0805E260`, но НЕ доказано, что именно он установлен/вызван в runtime. Прежняя трактовка `R3=8` как index 8 и утверждение, что `0x0804AF73` обязательно записывается при callsite `0x0804CD48`, ошибочны.
- [x] Отчёт run №175 `ndtp-callback-tables.md` подтверждает таблицы: в `0x0805E1C0` ненулевые callbacks находятся в index 1 (`0x0804AC35`), 5 (`0x0804AF55`), 6 (`0x0804AEFD`); в `0x0805E260` index 0 (`0x0804AF73`); в `0x0805E3B4` callbacks `+8` нулевые. Сами таблицы статически декодированы из HEX; активный index зависит от runtime-state.
- [x] Callback `0x0804AF72` использует входной object pointer: формирует `R0=object+0x5CA` (`0x20015482`), `R1=0x14`, `R2=0x080609B4` (строка `"%s"`), `R3=object+0x66` и вызывает helper `0x08020630`. Его пролог сохраняет аргументы и передаёт bounded-format параметры в `0x0802161E`, затем вызывает cleanup `0x08021644`; по ABI/аргументам это snprintf-подобная операция с буфером длиной 20 байт. Заполняемый диапазон — `0x20015482..0x20015495`; MSG находится сразу за ним по `0x20015496`. Поэтому этот callback-кандидат сам по себе не объясняет запись MSG (при условии подтверждения семантики нижнего formatter helper).
- [x] В том же entry `0x0804E714` есть ранний dispatch через global pointer `0x200160D0`: если он ненулевой, выполняется `MOV PC,R0` по `0x0804E734`. Значение runtime target и его writers ещё не восстановлены.
- [x] Исходный HEX не изменён. Отдельный `FIXED.hex` в artifact относится к ранее существовавшей сборке/патчу и не доказывает исправление NDTP MSG; runtime-теста нет.
- [ ] Следующий шаг: проследить все callback-кандидаты из таблиц (`0x0804AC34`, `0x0804AF54`, `0x0804AEFC`, `0x0804AF72`) и определить, какие из них реально могут писать в `0x20015496`. Для `0x0804AF72` проверить нижние formatter helpers `0x0802161E/0x08021644`; затем исследовать writers/target global dispatch pointer `0x200160D0`.

### Следующий инструментальный шаг: callback helper (2026-12-15)

- [x] `firmware-analysis/trace_ndtp_callback_registration.py` расширен: теперь отчёт печатает candidate record index 0 таблицы `0x0805E260` (не утверждая, что runtime выбрал этот index), тело callback `0x0804AF72`, direct callsites и дизассемблирование helper `0x08020630`, а также bytes/ASCII данных по `0x080609B4`.
- [x] Commit скрипта: `3e12d819b0011bfcaadfd88e734a77fc6c0a475a`.
- [x] GitHub Actions run №176 / ID `49592896308` запущен на указанном commit; при первом опросе был `queued`, затем завершился `success` (итог и artifact записаны ниже).
- [x] Run №176 / ID `49592896308` завершился `success`; job ID `152714890809`, все шаги успешны. Artifact ID `16904219058`, SHA-256 `e57d2786fa4d9b8f9cffb07a95f804458bb77a0ea736f56a8a21dc4a7a34cd93`, распакован в `/tmp/fw176`; отчёт содержит helper disassembly и строку `%s` по `0x080609B4`.
- [x] Скрипт `trace_ndtp_callback_registration.py` исправлен: прежняя маркировка `index 8` заменена на candidate record index 0 таблицы `0x0805E260`, так как caller R3 задаёт число записей. Commit `9a58463f132ce539599199f90d014e9a58d1d5cd`; run №177 / ID `49593280776` завершился `success`, job ID `152716292012`, artifact ID `16906381029`, SHA-256 `17dbdc690b9fec5e0e71fc7707160982fab0d5f13aa51c0fbaef4ba7bc6448ca`. Артефакт распакован в `/tmp/fw177`; новый заголовок подтверждает, что index 0 таблицы `0x0805E260` — кандидат, не гарантированно выбранный runtime.
- [x] Скрипт расширен для окон всех ненулевых callback-кандидатов (`0x0804AC34`, `0x0804AF54`, `0x0804AEFC`, `0x0804AF72`) и нижних formatter helpers `0x0802161E/0x08021644`. Commit `862e391053812bf5e6b149ec88a9f8fd76ed0d4c`; run №178 / ID `49593719098` создан; при первом опросе был `in_progress`, затем завершился `success` (итог ниже).
- [x] Run №178 / ID `49593719098` завершился `success`; job ID `152717857425`, все шаги успешны. Artifact ID `16904169778`, SHA-256 `85eb86e6cf227760d37558a6a41c6621bf2d89555a70c1921bec46235b2b5146`, распакован в `/tmp/fw178`; прочитан `ndtp-callback-registration.md`.
- [x] Проверены все ненулевые callback-кандидаты из table column +0x08: `0x0804AC34` пишет только в поля object `+0x6B4/+0x6B8`; `0x0804AF54` форматирует `%s` в буфер `+0x697` размером `0x10`; `0x0804AEFC` форматирует `%s` в буфер `+0x679` размером `0x1E`; `0x0804AF72` форматирует `%s` в буфер `+0x5CA` размером `0x14`. Ни один из этих статически разобранных callback bodies не содержит записи в `+0x5DE`; буфер `+0x5CA` заканчивается на `+0x5DD`, перед MSG. Это сужает круг, но не закрывает runtime-selected index и косвенные side effects helper-ов.
- [x] Helper `0x08020630` сохраняет destination/size/format/vararg registers, вычисляет `size-1` и передаёт параметры formatter engine `0x0802161E`; `0x0802161E` создаёт stream/context и вызывает `0x0802098C`. `0x08021644` и соседний код содержат byte-output helpers. Точная граница/роль отдельных low-level callbacks требует CFG-проверки; по аргументам callback `0x0804AF72` ограниченный destination — `object+0x5CA`, size 20, format `%s`, source `object+0x66`.

- [x] Скрипт дополнен дизассемблированием handler-ов, которые вызываются из table columns +0x00/+0x0C/+0x10: `0x08041678`, `0x08051F8A`, `0x08051FAC`, `0x08044FBA`, `0x08044FAA`. Commit `dfc81a928384b1da14ef723073936a8283f35980`; Actions run №179 / ID `49594037127` запущен, последняя проверка `in_progress`, job ID `152719012162`.
- [x] Run №179 / ID `49594037127` завершился `success`; job ID `152719012162`, все шаги успешны. Artifact ID `16905758223`, SHA-256 `da4d5f49031ce78f3312057d032b2e363d76088e924ff269f44dcc66394ab391`, распакован в `/tmp/fw179`; прочитан `ndtp-callback-registration.md`.
- [x] State handlers из table columns +0x00/+0x0C/+0x10 не содержат записи MSG: `0x08041678` просто возвращает 1; `0x08051F8A` проверяет поля `+0x19C/+0x6B4` и возвращает код состояния; `0x08051FAC` возвращает отрицание `[object+0x1A0]`; `0x08044FBA/0x08044FAA` увеличивают только `[object+0x178]` и возвращают 0/1. Это не объясняет `+0x5DE`.
- [x] Найдена более важная команда-диспетчеризация в функции `0x0804AFC0`: входной объект хранится в R4; при получении строки в `object+0x66` цикл ищет совпадение среди 60 строковых указателей из таблицы `0x0805D9EC`, а затем загружает handler из параллельной таблицы `0x0805DADC` по тому же индексу и вызывает его через `BLX R1` в `0x0804B12E` с `R0=object`. Это доказанный косвенный вызов обработчика входной команды; его handlers — новый главный круг поиска MSG producer.

- [ ] Декодировать парные таблицы команд `0x0805D9EC` (60 строковых указателей) и `0x0805DADC` (60 handler pointers), вывести index/name/handler, затем построить CFG/data-flow каждого handler-а, который может менять объект `0x20014EB8`. Приоритет — найти записи в `object+0x5DE`/`0x20015496`, изменения буфера `object+0x66`, indirect calls и bulk copy. Не путать этот command-dispatch с state tables `0x0805E1C0/0x0805E260/0x0805E3B4`.
- [x] Уточнена маркировка отчёта: запись `0x0805E260` — только candidate record index 0 для соответствующей таблицы; R3 передаётся как размер таблицы, а активный index runtime-зависим.
- [x] Скрипт commit `9a58463f132ce539599199f90d014e9a58d1d5cd` (`Clarify callback table index is dynamic, not caller count`); run №177 и его artifact/result указаны выше.
- [x] Run №175 / ID `49592560446` завершился `success`; job ID `152713674057`, artifact ID `16905816463`, SHA-256 `43d36d413b6fc840383294c3d14a8c95b6dd2eac95a8d46287d0288761808e58`. `ndtp-callback-tables.md` скачан и изучен; установлены три таблицы и динамическая семантика count/index (см. поправку выше).


### Следующий проход: NDTP input-command handlers (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` дополнен декодированием двух параллельных таблиц по 60 элементов: имена команд `0x0805D9EC` и function pointers `0x0805DADC`. Для каждого уникального handler строится ограниченный CFG walk (до 120 инструкций), собираются stores с displacement >= `0x500`, прямые/косвенные calls и признаки записи в `+0x5DE`.
- [x] Commit: `f4bb5086a7b1694038b314035bb68eac4c01f387` (`Trace 60 NDTP input command handlers for MSG writes`).
- [x] Actions run №180 / ID `49595248542` запущен на этом commit; последняя проверка `queued`, artifact ещё нет.
- [ ] После завершения run №180 скачать artifact и изучить список index/name/handler. Проверить CFG summary каждого handler, особенно функции с store displacement `+0x5DE`, вычислением адреса `0x20015496`, записью в `+0x5C0..+0x5E0`, а также вызывающие generic copy/format/setter helpers. Если ни один прямой handler не пишет MSG, перейти по их indirect calls и bulk memory operations.
- [x] Дополнительная связь: функция `0x0804AFC0` вызывается из владельца объекта `0x0804CBB0` с `R0=0x20014EB8`. При завершении входной строки (CR/LF) она завершает строку по `object+0x66`, загружает callback из `[object+0x5C0]` в `0x0804B084` и вызывает его через `BLX R1` в `0x0804B08C` с `R0=object`. Если callback отсутствует, переходит к поиску команды по таблице `0x0805D9EC` и вызывает соответствующий handler из `0x0805DADC` в `0x0804B12E`. Таким образом, поле `+0x5C0` относится к callback входного serial/AT command parser; command handler table — отдельный путь.


### Результаты command-handler run №180 (2026-12-15)

- [x] Run №180 / ID `49595248542` завершился `success`; job ID `152723332530`, все шаги успешны. Artifact ID `16907485897`, SHA-256 `7b5ee82c87c8295e3303877d467198c8d96634f46ffd464e35fdce5da482d332`, распакован в `/tmp/fw180`; отчёт `ndtp-callback-registration.md` изучен.
- [x] Из таблиц `0x0805D9EC`/`0x0805DADC` восстановлены 60 пар index/name/handler. Среди имён есть `CGREG`, `CSQ`, `CGATT`, `COPS`, `RING`, `BUSY`, `NO CARRIER`, `FTPPUT`, `+FTPSIZE`, `IPR`, `NORMAL POWER DOWN`, `CPBF`, `CPBS`, `CLIP`, `NETOPEN`, `NETCLOSE`, `CIPOPEN`, `IPCLOSE`, `CFTPSSTART`, `CFTPSLOGIN`, `CFTPSLOGOUT`, `CFTPSGET`, `MISSED_CALL`, `CCLK`, `CNTP`, `HTTPACTION`, `HTTPHEAD`, `DOWNLOAD`; остальные entries включают пустые/внутренние tokens.
- [x] Для каждого уникального handler выполнен ограниченный CFG walk (до 120 инструкций), собраны stores с displacement >= `0x500` и calls. В этих локальных CFG не найдено прямого store `[object+0x5DE]`; это не исключает computed pointer, indirect setter, вызванный helper или bulk copy.
- [x] Найдены важные изменения близких полей: `0x0804B182` (index 7) очищает `[object+0x5C0]` и сбрасывает input-buffer counters; `0x0804B374` (RING) меняет `[object+0x5BA]`; `0x0804B3D6` (index 8) меняет `[object+0x5BC]`; `0x0804B580/0x0804B5AA/0x0804B5EC` управляют HTTP-related полями; `0x0804CBA4` (MISSED_CALL) сбрасывает `[object+0x5BA]`.
- [x] Обнаружен новый callback setter: command handler `0x08053A88` (table index 23) после вызова `0x080502CC` записывает константный Thumb pointer `0x08053AB1` в `[object+0x5C0]` по `0x08053AA8`. Следовательно, callback field может содержать не только targets из state table; его фактический callback `0x08053AB0` нужно разобрать отдельно.
- [x] Callback `0x08053AB0` разобран в run №181; его helper side effects вынесены в следующий этап (см. ниже).

### Следующий инструментальный шаг: command-installed callback (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` расширен CFG-дизассемблированием callback `0x08053AB0`, который устанавливается командным handler `0x08053A88` в `[object+0x5C0]`.
- [x] Commit: `cf0e1baf371e10da6f418fac26443c32415cd49d` (`Trace callback installed by NDTP command handler`).
- [x] Actions run №181 / ID `49595989833` запущен на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [ ] После завершения run №181 проверить все memory writes и calls callback `0x08053AB0`; затем trace helper `0x080502CC` и caller conditions для table index 23. Приоритет — доказать или исключить запись в `0x20015496`.

### Результаты command-installed callback run №181 (2026-12-15)

- [x] Run №181 / ID `49595989833` завершился `success`; job ID `152726001928`, все шаги успешны. Artifact ID `16908190434`, SHA-256 `543c1c68f16cb1dba42d4490905a82f2ad8a38365641335c5252579130f85695`, распакован в `/tmp/fw181`; изучен `ndtp-callback-registration.md`.
- [x] Callback `0x08053AB0`, установленный в `[object+0x5C0]` handler-ом `0x08053A88`, разбирает входную строку в `object+0x66`: заменяет байты `0xA7` на `0x5F`, выполняет string comparisons через `0x08020CE2`, проверяет/обрабатывает checksum и вызывает parser `0x08054C40` с буфером `object+0x73` и destination/structure `object+0x134`.
- [x] В ветке, где глобальный byte `0x20013389 == 1`, callback устанавливает его в 2 и вызывает `0x0803AEE2`, затем `0x080536A8`. Это потенциально значимые interprocedural side effects; эти функции ещё не разобраны.
- [x] В CFG walk callback `0x08053AB0` (до 120 инструкций) не обнаружен direct store с displacement >= `0x500`, в частности не найден direct store в `object+0x5DE`. Это не исключает side effects вызываемых helper-ов и пути за пределами ограниченного CFG.
- [x] Helper calls `0x080536A8`, `0x0803AEE2`, `0x08054C40`, `0x080502CC` и CFG callback `0x08053AB0` разобраны в run №182; оставшаяся косвенная таблица `0x0805ED4C` вынесена в отдельный следующий этап.

### Следующий инструментальный шаг: callback helper side effects (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` расширен: CFG walk callback `0x08053AB0` увеличен до 300 инструкций; добавлены CFG traces для `0x080536A8`, `0x0803AEE2`, `0x08054C40`, `0x080502CC`, включая stores с displacement >= `0x500` и call targets.
- [x] Commit: `3b6bb081934a3a379a81334e083866ca763f7c78` (`Trace callback helper side effects and expand callback CFG`).
- [x] Actions run №182 / ID `49596587633` запущен на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [ ] После завершения run №182 проверить, изменяют ли helper-ы MSG `0x20015496`, message code `0x20014960`, event flags или object fields; если helper вызывает ещё indirect targets, проследить их до конечных stores.

### Результаты callback helper run №182 (2026-12-15)

- [x] Run №182 / ID `49596587633` завершился `success`; job ID `152733332530`, все шаги успешны. Artifact ID `16906497774`, SHA-256 `6e313d19e9f3405a4b476a61fecf66bc783187b99e3a448b5d6a268d8532c3a4`, распакован в `/tmp/fw182`; изучен `ndtp-callback-registration.md`.
- [x] Увеличенный CFG `0x08053AB0` (до 300 инструкций) показал вторую косвенную диспетчеризацию: после парсинга входной строки callback перебирает таблицу `0x0805ED4C` с шагом `0x0C` до смещения `0x27C`, сравнивает parser result с полем `[entry+8]`, загружает function pointer `[entry+4]` и вызывает его через `BLX R1` в `0x08053C2E` с `R0=stack buffer`. Это новый вероятный путь к обработчику содержимого; table handlers ещё не декодированы.
- [x] Helper `0x08054C40` парсит входную строку и заполняет pointer array по `[R2 + index*4]`; callback передаёт туда `R2=object+0x134`. В показанном CFG записи ограничены этим массивом, прямой MSG store не найден.
- [x] Helper `0x080536A8` форматирует входной аргумент в `0x200211F4` (размер 7), затем пишет halfword 0 в `0x2001F128+0x2C` и 30 в `0x2001F128+0x26`; это другой глобальный context object, не NDTP MSG `0x20015496`.
- [x] Helper `0x0803AEE2` вызывает `0x08036782` с константными аргументами; в ограниченном CFG прямой записи MSG нет. Helper `0x080502CC` нормализует/копирует строку из `object+0x138` в глобальный буфер `0x2001EFB8` длиной 16; MSG field не затрагивается.
- [x] В CFG `0x08053AB0` не найден прямой store с displacement >= `0x500`; остаётся косвенный вызов из таблицы `0x0805ED4C` как главный незакрытый путь.
- [x] Таблица `0x0805ED4C` декодирована в run №183; все callback handlers получили CFG summary. Прямых stores в MSG и больших object offsets не найдено; следующий приоритет — slot callback pointers, используемые непосредственно NDTP task handler-ом `0x08043710`.

### Следующий инструментальный шаг: secondary callback table (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` дополнен декодированием 53 записей таблицы `0x0805ED4C` со stride `0x0C`: string pointer `[entry+0]`, callback pointer `[entry+4]`, match/value `[entry+8]`. Для каждого уникального callback строится ограниченный CFG walk (до 120 инструкций), собираются stores с displacement >= `0x500`, calls и прямые stores `+0x5DE`.
- [x] Commit: `04cd4c412cb0bfcca55397c21ccba60c76957b55` (`Trace secondary callback table used by NDTP input parser`).
- [x] Actions run №183 / ID `49597239671` запущен на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [ ] После завершения run №183 изучить все пары name/handler/match и найти callback-ы, которые пишут в MSG или вызывают setter/copy helpers. Если ни один handler не пишет напрямую, проследить indirect calls и pointer destinations до конечных stores.

### Результаты secondary callback table run №183 (2026-12-15)

- [x] Run №183 / ID `49597239671` завершился `success`; job ID `152730437170`, все шаги успешны. Artifact ID `16905814133`, SHA-256 `5393957f9c482f45738fd39a2115192fa80dbd429da86810b2b4298ab5c45f1e`, распакован в `/tmp/fw183`; изучен `ndtp-callback-registration.md`.
- [x] Таблица `0x0805ED4C` содержит 53 записи по 12 байт: string/name pointer `+0`, handler pointer `+4`, match/value `+8`. В ней распознаны параметры `apn`, `ipp`, `gbr`, `odo`, `sim`, `sel`, `bin`, `rver`, `trm`, `swt`, `clsp`, `clean`, `conf`, `nav`, `fil`, `mgt`, `gnss`, `gsmmode`, `ptp`, `pmd`, `per`, `pascor` и короткие ключи.
- [x] Для всех уникальных handler targets выполнен ограниченный CFG walk (до 120 инструкций). Ни один handler не показал прямого store с displacement >= `0x500`, и ни один не пишет напрямую в `object+0x5DE`; handlers получают `R0=parsed stack buffer`, а не NDTP object pointer. Это делает данную таблицу конфигурационным parser path, а не доказанным MSG producer. Helper/indirect side effects за пределами CFG не исключены.
- [x] На данный момент callback `0x08053AB0` и обе его диспетчеризации (`0x0805ED4C`, 53 entries; `0x0805D9EC/0x0805DADC`, 60 command entries) не дали прямого writer для `0x20015496`.
- [x] Следующий slot callback path поставлен в отдельный анализ run №184: проверяются owner state-machine `0x0804D190` и init helpers `0x080539C4`, `0x08048D34`, `0x0804B36C` на записи в object slots `+8/+0x14/+0x20` и cursor fields `+0x60/+0x64`.

### Следующий инструментальный шаг: slot callback writers (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` дополнен CFG traces для owner state-machine `0x0804D190` (до 600 инструкций) и init helpers `0x080539C4`, `0x08048D34`, `0x0804B36C` (до 180 инструкций). Скрипт собирает STR/STM к смещениям `+0x08`, `+0x14`, `+0x20`, `+0x60`, `+0x64` и все call targets.
- [x] Commit: `27be31657e9ae023537e0633eea6d31e5cdc07fd` (`Trace NDTP task slot callback initialization paths`).
- [x] Actions run №184 / ID `49598724775` запущен на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [x] Run №184 завершился `success`; результаты и ограничение TBH switch зафиксированы ниже. Следующий анализ должен пройти switch table в `0x08048D34`, а не считать отсутствие stores в его неполном CFG доказательством.

### Результаты slot callback writer run №184 (2026-12-15)

- [x] Run №184 / ID `49598724775` завершился `success`; job ID `152735790020`, все шаги успешны. Artifact ID `16908477853`, SHA-256 `a80336d8acbdb566454541d69c1acb97464414a4cf0180ecc1cf8f9b639bd92c`, распакован в `/tmp/fw184`; изучен `ndtp-callback-registration.md`.
- [x] Owner state-machine `0x0804D190` (CFG walk 600 инструкций) пишет slot cursor `[object+0x60]` в `0x0804E2D0`; в просмотренном CFG нет stores к callback slots `+0x08/+0x14/+0x20` и нет store к `[object+0x64]`. Он содержит много state updates к `+0x5BA`, `+0x5BC`, `+0x178`, `+0x6BC..+0x6CD`, но не к MSG `+0x5DE`.
- [x] `0x080539C4` не пишет slot/cursor fields, но содержит global indirect dispatch через `[0x2001EFCC]`; `0x0804B36C` только записывает `0x3D` в `[object+0x65]`.
- [x] Важное ограничение: `0x08048D34` — функция, получающая object pointer в R1 (сохраняет его в R5), но CFG walker остановился на `TBH [PC,R0,LSL#1]` в `0x08048DB0` после `CMP R0,#0x1F`. Следовательно, зафиксированные 35 инструкций не покрывают 32 switch cases; отсутствие slot stores в этом отчёте НЕ является доказательством отсутствия записей в остальных case branches.
- [x] TBH table расположен с `0x08048DB4`, содержит 32 halfword offsets; targets вычисляются как `table_base + 2*entry`. Примеры targets: case 0 -> `0x08048DF4`, case 1 -> `0x08049186`, case 2 -> `0x08048E0E`, case 3/default -> `0x0804965A`, case 4 -> `0x080491FE`. Полный список и case CFG ещё нужно вывести автоматически.
- [ ] Следующий шаг: добавить корректное TBH/TBB table traversal в `walk_cfg`, проследить все 32 cases функции `0x08048D34`, дополнительно включить owner/caller `0x0804CBB0` и parser `0x0804AFC0`; искать stores в object slots `+8/+0x14/+0x20`, `+0x5DE`, и indirect calls. Только после этого решать, где инициализируется callback для `0x0804373A`.

### Следующий инструментальный шаг: TBH/TBB-aware slot CFG (2026-12-15)

- [x] `walk_cfg` дополнен поддержкой Thumb `TBH`/`TBB`: считывает таблицу с PC-relative base, определяет число cases из предшествующего `CMP`, вычисляет branch targets и обходит все case blocks. Это устраняет неполноту CFG run №184 для `0x08048D34`.
- [x] В slot trace добавлены `0x0804CBB0` и `0x0804AFC0`; лимит CFG увеличен до 1000 инструкций для `0x0804D190` и `0x08048D34`.
- [x] Commit: `a607bd03d56ec77f4a8b3bc9d543128d8fffb4ec` (`Follow Thumb TBH/TBB switch cases in slot initialization trace`).
- [x] Actions run №185 / ID `49599672413` запущен на этом commit; последняя проверка `in_progress`, artifact пока отсутствует.
- [x] Run №185 завершился `success`; TBH cases и object-slot stores проверены. Прямых writers для callback slots в этих функциях не найдено; следующий этап — interprocedural pointer/bulk-copy provenance по всем 51 материализациям объекта.

### Результаты TBH-aware slot CFG run №185 (2026-12-15)

- [x] Run №185 / ID `49599672413` завершился `success`; job ID `152739196078`, все шаги успешны. Artifact ID `16908099975`, SHA-256 `8aa28d4f1682214160ba0b786fff1c65928a6d436f324585717f36525232d89f`, распакован в `/tmp/fw185`; отчёт `ndtp-callback-registration.md` и `ndtp-slot-callback-trace.md` изучены.
- [x] TBH/TBB traversal корректно прошёл 32 cases в `0x08048D34` (table `0x08048DB4`) и ещё 10 cases в `0x080498B2`; в owner state-machine `0x0804D190` прошёл 8 cases в `0x0804D3C4` и 6 cases в `0x0804E410`.
- [x] После полного CFG traversal `0x0804D190` (947 инструкций) и `0x08048D34` (971 инструкция), а также анализа `0x0804CBB0`, `0x0804AFC0`, `0x080539C4`, `0x0804B36C`, не найдены прямые word stores в slot callback fields `object+0x08/+0x14/+0x20`. В `0x0804D190` подтверждены только writes `[object+0x60]` и `[object+0x64]` (slot cursor/state). Stores `STRH [R1,#8]` в `0x0804E4A2/0x0804E4CE` относятся к отдельному base `0x2001F128`, не к NDTP object.
- [x] `ndtp-slot-callback-trace.md` по-прежнему находит только callback load `[slot+8]` в `0x08043734` и indirect call `0x0804373A`; локальный symbolic scan не находит ни одного writer для `[0x20014EC0]`, `[0x20014ECC]`, `[0x20014ED8]`. Это не исключает initialization через copy/descriptor/indirect setter в других call paths.
- [ ] Следующий шаг: расширить pointer provenance по всем 51 материализациям `0x20014EB8` из `ndtp-msg-object-trace.md`; для каждой reachable функции найти calls, где R0-R3 содержат object или interior pointer, особенно generic copy/setter/descriptor helpers. Проверить копирования в диапазон `object+0x5DE` и поля slot callback; затем отследить любые callback targets, которые всё же загружаются из RAM.

### Следующий инструментальный шаг: interprocedural pointer-call inventory (2026-12-15)

- [x] `trace_ndtp_msg_writers.py` расширен: при каждом локальном `MOVW/MOVT` materialization объекта `0x20014EB8` скрипт теперь отслеживает calls, в которых R0-R3 содержат object/interior pointer, и отдельно помечает потенциальный bounded write, диапазон которого пересекает MSG `0x20015496`.
- [x] Commit: `e373eb1da975433ea3b82d412da46ee05c7bae19` (`Trace calls receiving NDTP object and interior pointers`).
- [x] Actions run №186 / ID `49601174518` запущен на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [x] Run №186 call inventory изучен: найдено 9 вызовов с object/interior pointers, но ни один не является подтверждённой bulk-copy записью в MSG. Следующий проход добавляет seeds для функций, получающих object pointer через входные аргументы, поскольку materialization-only scan их не покрывает.

### Результаты interprocedural pointer-call run №186 (2026-12-15)

- [x] Run №186 / ID `49601174518` завершился `success`; job ID `152744592343`, все шаги успешны. Artifact ID `16908599888`, SHA-256 `d3b9aa0e644e7083a35b805dcd26ff998582eaf5a4ae17287788aa34812191de`, распакован в `/tmp/fw186`; прочитан `ndtp-msg-writers.md`.
- [x] По 51 локальному OBJECT/FIELD materialization скрипт нашёл 9 calls, где R0-R3 содержат object/interior pointer. Ни одного computed store, пересекающего `0x20015496`, и ни одного literal load OBJECT/FIELD не найдено.
- [x] Классифицированы кандидаты: `0x0802C56A` и `0x08033F70` только очищают halfword по переданному `object+0x1B8`; `0x0804F454` записывает sentinels в `object+0x604/+0x62C/+0x654`; `0x08051CD0` не использует переданный object pointer и читает global word через `0x0802BD44`; `0x0804664A` не имеет stores в линейном теле; `0x08020D78` получает interior pointer `object+0x697`, далеко от MSG `+0x5DE`.
- [x] Подтверждённое ограничение: call inventory стартует от локальных MOVW/MOVT materializations и останавливается на ветвлениях; функции, получающие `0x20014EB8` как входной аргумент в R0/R1, покрыты не полностью.
- [x] Seed-based pointer tracing добавлен в commit `f0dfc5511d44165235e99312cc666fa5caee6d34`; результат проверяется в Actions run №187.

### Следующий инструментальный шаг: seed-based object argument tracing (2026-12-15)

- [x] `trace_ndtp_msg_writers.py` дополнен seed-based local scans для функций, получающих `0x20014EB8` через R0/R1: `0x0804D190`, `0x08048D34`, `0x0804CBB0`, `0x0804AFC0`, `0x0804AF90`, `0x0804F454`, `0x080539C4`, `0x0804B36C`, `0x0804E714`, `0x08043710`, `0x08034004`.
- [x] Добавлены отдельные seed scans для всех известных TBH case targets функций `0x0804D190` и `0x08048D34`, сохраняя `R4`/`R5=OBJECT`; собираются calls, writes в MSG и slot/cursor fields.
- [x] Commit: `f0dfc5511d44165235e99312cc666fa5caee6d34` (`Add seeded pointer traces for NDTP object argument functions`).
- [x] Actions run №187 / ID `49602295079` запущен на этом commit; последняя проверка `in_progress`, artifact пока отсутствует.
- [x] Run №187 завершился `success`; seed-based call inventory изучен. Обнаружен новый критический путь через global dispatch pointer `0x200160D0`; 22 state-label targets будут разобраны в следующем проходе.

### Результаты seed-based object pointer run №187 (2026-12-15)

- [x] Run №187 / ID `49602295079` завершился `success`; job ID `152748624279`, все шаги успешны. Artifact ID `16909457293`, SHA-256 `33c56c7eaa3e51a7ec41edaa88173cfbed1eb347deff61211875f21301f1417e`, распакован в `/tmp/fw187`; прочитан `ndtp-msg-writers.md`.
- [x] Seeded scans по known object-argument functions и TBH cases не нашли direct store в `0x20015496` или slot callback fields. Найдены calls: `0x0804373A` — indirect callback `[slot+8]` с R0=OBJECT; `0x08048E00` и `0x0804DA9E` — `BL 0x0804A7AA` с R0=OBJECT; `0x0804AF98` — `BL 0x08020F0A` с R0=OBJECT; `0x0804CBC4` — parser `0x0804AFC0`; `0x0804D1A8` — `0x08042416` с R1=OBJECT; `0x0804E75E` — indirect callback с R0=OBJECT; `0x08055E44` — `0x08055CD2` с R0=OBJECT.
- [x] Ключевой факт инициализации: `0x0804AF90` выполняет `MOVW R1,#0x679`, сохраняет OBJECT в R4 и вызывает `0x08020F0A` с `R0=0x20014EB8`, `R1=0x679`. `0x08020F0A` — zero-fill/memset helper (R2=0, loop stores); следовательно, initialization очищает диапазон `0x20014EB8..0x20015530`, включая MSG byte `0x20015496` (offset `+0x5DE`) и slot callback fields. Затем `0x0804AF90` ставит `[object+0x65]=0x3D`.
- [x] `0x0804AF90` вызывается из initialization branch `0x0804CCA0` внутри owner path; этот branch выбирается при нулевом global state pointer `[0x20015598]`. Это подтверждает, что MSG гарантированно обнуляется при первичной инициализации объекта; пока не найден подтверждённый последующий writer.
- [x] Обнаружен главный незакрытый indirect state path: функция `0x0804E714` загружает global dispatch pointer `[0x200160D0]` и при ненулевом значении выполняет `MOV PC,R0` в `0x0804E734`. В owner state machine `0x0804D190` регистр SL указывает на `0x200160D0`; state labels записываются в этот global pointer, затем dispatch выполняется через `MOV PC,R1` в `0x0804D1FE`.
- [x] Literal pool `0x0804DF74..0x0804E02C` содержит 22 уникальных Thumb state-label targets, включая `0x0804D200`, `0x0804D27E`, `0x0804D4F2`, `0x0804D426`, `0x0804D730`, `0x0804D472`, `0x0804D4AC`, `0x0804D524`, `0x0804D562`, `0x0804D57E`, `0x0804D5A2`, `0x0804D5DA`, `0x0804D5FE`, `0x0804D61A`, `0x0804D650`, `0x0804D678`, `0x0804D692`, `0x0804D6B8`, `0x0804D6DA`, `0x0804D6FE`, `0x0804D70A`, `0x0804D75A`. Эти targets не все покрывались предыдущим CFG walk, поскольку вход осуществляется через dynamic `MOV PC`.
- [x] 22 state-label targets добавлены в CFG trace в commit `8bb694c32b86535c9b6bb9aca744321d0d1eabeb`; результат ожидается в run №188.

### Следующий инструментальный шаг: dynamic global-dispatch state labels (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` дополнен поиском 22 Thumb state-label targets из literal pool `0x0804DF74..0x0804E02C`, который записывается в global dispatch pointer `0x200160D0`. Для каждого target запускается CFG walk (до 360 инструкций) с предположением `R4=OBJECT`; собираются stores в `+0x5DE`, `+0x5BA/+0x5BC/+0x5C0`, `+0x60/+0x64`, прямые calls и indirect control transfers.
- [x] Commit: `8bb694c32b86535c9b6bb9aca744321d0d1eabeb` (`Trace dynamic state labels from NDTP global dispatcher`).
- [x] Actions run №188 / ID `49603640797` создан на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [x] Run №188 завершился `success`; все 22 state-label targets проверены. Прямых stores в MSG нет; выявлены общие helper calls, которые будут прослежены отдельно.

### Результаты dynamic global-dispatch state-label run №188 (2026-12-15)

- [x] Run №188 / ID `49603640797` завершился `success`; job ID `152753453560`, все шаги успешны. Artifact ID `16909722586`, SHA-256 `8b900aa88696e54d1a30d4f7302474c1c7ce152df06579372b9127771a684c7e`, распакован в `/tmp/fw188`; изучен `ndtp-callback-registration.md`.
- [x] Все 22 literal state-label targets из `0x0804DF74..0x0804E02C` прошли CFG trace с `R4=OBJECT`. В ни одном target не найден direct store через R4 в `object+0x5DE`; также не обнаружены direct writes в callback slots `+8/+0x14/+0x20`.
- [x] State handlers обновляют другие поля: в частности `object+0x5BA`, `object+0x5BC`, `object+0x60`, а также `object+0x178`, `+0x6BC/+0x6BD`. Это state/slot status, не MSG.
- [x] Ключевой state path `0x0804D6FE/0x0804D70A/0x0804D730/0x0804D75A` сходится на общей последовательности `0x0804DAE2..0x0804E330`; в ней вызываются `0x0804B36C`, `0x0804E800`, `0x08039F84`, `0x08039F9E`, `0x08020FF8`, `0x08020C90`, и далее NDTP task handler `0x08043710` в `0x0804E2F0`. Значит, state machine действительно приводит к builder path, но сам state-label code MSG не записывает.
- [x] Другие state labels вызывают `0x080432E4` (`0x0804D224`, `0x0804D3F4`), `0x0804A7AA` (`0x0804DD1A`, `0x0804DD34`), `0x0804ACAE`, `0x08042416`, `0x08051FB4`, `0x080368A8`, `0x0802DB0A`. Эти helper-ы остаются кандидатами на косвенный side effect.
- [x] Helper trace запущен в run №189, commit `18a7107e2600135c102701906fcc4c3d2ea39d18`.

### Следующий инструментальный шаг: state-machine helper side effects (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` дополнен CFG traces (до 240 инструкций) для helpers, вызываемых dynamic state labels: `0x080432E4`, `0x0804A7AA`, `0x0804ACAE`, `0x08042416`, `0x08055CD2`, `0x08051FB4`, `0x08039F84`, `0x08039F9E`, `0x080368A8`, `0x0802DB0A`. Отчёт включает stores с displacement >= `0x500`, direct calls и первые инструкции.
- [x] Commit: `18a7107e2600135c102701906fcc4c3d2ea39d18` (`Trace state-machine helper side effects for NDTP MSG`).
- [x] Actions run №189 / ID `49604520276` создан на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [x] Run №189 завершился `success`; helper CFGs изучены. Новый кандидат на косвенную запись — `0x08055CD2 -> 0x08055A5C`; требуется восстановить индекс и destination offset.

### Результаты state-machine helper run №189 (2026-12-15)

- [x] Run №189 / ID `49604520276` завершился `success`; job ID `152756640839`, все шаги успешны. Artifact ID `16909803069`, SHA-256 `62c25d51d6f806fff857f4379479c47d0207828ac51b08ce065719c5c28e5b6a`, распакован в `/tmp/fw189`; изучен `ndtp-callback-registration.md`.
- [x] `0x080432E4` только перенаправляет управление в `0x0804E800`; `0x0804A7AA` ограничивает значение из `[object+0x6B4]` и возвращает min(value,5); `0x0804ACAE` формирует descriptor и вызывает `0x08032FD0`; `0x08042416` читает global flag `0x20017A53`; `0x08051FB4` обновляет global flags и halfword `0x2001F128+0x62`; `0x08039F84/0x08039F9E` читают state bytes; `0x080368A8` устанавливает global flag; `0x0802DB0A` читает global state. Прямых stores в MSG нет.
- [x] Выявлен важный потенциальный writer: `0x08055CD2` вычисляет `R1 = R0 + (index & 0x7F)*0x1C`, пишет поля записи по `+0xD8/+0xDC/+0xE0/+0xE8`, затем передаёт `R1 += 0xD0` в helper `0x08055A5C`. Таким образом helper получает destination `OBJECT + index*0x1C + 0xD0`; при index=45 это `OBJECT+0x5BC`, а запись helper-а по offset `+0x22` попала бы ровно в MSG `OBJECT+0x5DE`. Это пока арифметическая гипотеза, не доказанный store.
- [x] В state target trace `0x08055CD2` вызывается из `0x08055E44` с `R0=OBJECT`, но значения R1 (index), R2 и R3 из caller context ещё не восстановлены. Без этих аргументов нельзя утверждать, что index=45 или что helper пишет в MSG.
- [x] Helper `0x08055A5C` и caller context `0x08055CD2` добавлены в следующий Actions trace (run №190); результаты ожидаются.

### Следующий инструментальный шаг: indexed MSG helper/caller context (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` дополнен CFG trace для helper `0x08055A5C` и поиском всех прямых callers `0x08055CD2`/`0x08055A5C` с окном `-24..+8` инструкций для восстановления R1/R2/R3.
- [x] Commit: `3afb32a22b4df1f57d889646bce4521b03708e0d` (`Trace indexed MSG helper and all caller argument contexts`).
- [x] Actions run №190 / ID `49605506208` создан на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [ ] После завершения run №190 вычислить фактический effective address всех stores в `0x08055A5C` с учётом входного R1 и значения index из caller `0x08055E44`; проверить пересечение с `0x20015496`.

### Исправление ошибки run №190 (2026-12-15)

- [x] Run №190 / ID `49605506208` завершился `failure` на шаге `Trace NDTP callback registration candidate` (job ID `152760190067`); traceback `trace_ndtp_callback_registration.py:449`, `NameError: immop is not defined`. Предшествующие workflow steps прошли; artifact не создан. Ошибка в новом диагностическом скрипте, не в прошивке.
- [x] Исправлено извлечение immediate target: вместо несуществующей `immop()` используется поиск `ARM_OP_IMM` в operands. Commit: `ed9b50b3d74f3d1d361455941a568f42858f8a33` (`Fix direct caller target extraction in indexed MSG trace`).
- [x] Actions run №191 / ID `49605968435` запущен на fix commit; последняя проверка `queued`, artifact пока отсутствует.
- [x] Run №191 не дал artifact из-за SKIPDATA exception; исправление проверено в run №192. Ложный callsite `0x08055E44` отвергнут: прямой XREF scan его не подтвердил.

### Исправление SKIPDATA ошибки run №191 (2026-12-15)

- [x] Run №191 / ID `49605968435` завершился `failure` на том же шаге `Trace NDTP callback registration candidate` (job ID `152761862680`); `capstone.CsError: Information irrelevant for 'data' instruction in SKIPDATA mode (CS_ERR_SKIPDATA)` на line 449 при вызове `x.group()` для SKIPDATA pseudo-instruction.
- [x] Добавлен guard `if not x.id: continue` перед чтением instruction groups/operands; это тот же класс защиты, который ранее применялся в других Capstone scans. Commit: `255d981553320edef0b15a6de849fbbf81f50a2e` (`Skip Capstone data pseudo-instructions in caller scan`).
- [x] Actions run №192 / ID `49606481139` создан на fix commit; последняя проверка `queued`, artifact пока отсутствует.
- [x] Run №192 завершился `success`; caller contexts восстановлены. Следующий шаг — полное тело helper `0x08055A5C` и callers его caller-функции `0x08041FD0`.

### Результаты indexed MSG helper/caller run №192 (2026-12-15)

- [x] Run №192 / ID `49606481139` завершился `success`; job ID `152763698000`, все шаги успешны. Artifact ID `16911584267`, SHA-256 `90276fd0066f66ca84fa6b667fbbd91af2ac25817ca9e291331d6f66b3a7e567`, распакован в `/tmp/fw192`; изучен `ndtp-callback-registration.md`.
- [x] Прямые callers `0x08055CD2` установлены: `0x08041FA8` (R1=`0x40`, index 64; R0 — входной указатель caller-а), `0x08041FF6` внутри функции `0x08041FD0` (R1 — входной index, R0 — входной base pointer), и `0x0804E98C` (R1=`0x81`, после маски index=1; R0=R4 object). Предыдущий seed-scan кандидат `0x08055E44` не является прямым caller-ом; это ложноположительный результат линейного прохода через границу функции.
- [x] Для прямого caller `0x0804E98C` index=1, поэтому destination helper-а `OBJECT+0xD0+0x1C` не пересекает MSG. Для `0x08041FA8` index=64, destination `R0+0x7D0`, также не совпадает с `OBJECT+0x5DE` при base=OBJECT.
- [x] Caller `0x08041FD0` принимает base в R0 и index в R1; маскирует index до 7 бит, вычисляет entry `R0 + index*0x1C`, проверяет поля `+0xDC` и `+0xD4`, и только при выполнении divisibility condition вызывает `0x08055CD2` с тем же R0/R1. Фактический caller-ы `0x08041FD0`, base pointer и runtime index ещё не восстановлены.
- [x] Helper `0x08055A5C` имеет 101 CFG-инструкцию. Он читает заголовок по R1, использует nibble из `[R1]` для выбора descriptor из таблицы `[R0+0x10 + nibble*4 +0xC]`, читает поля `[R1+4]` и `[R1+0xC]`, затем вызывает `0x08055C0C`. В напечатанных первых 24 инструкциях нет записи в MSG; CFG summary не вывел stores с displacement >= `0x500`, но полное тело и динамические stores не распечатаны, поэтому вывод о записи в +0x22 пока невозможен.
- [x] Полное тело helper `0x08055A5C`, helper `0x08055C0C` и callers `0x08041FD0/0x08041F92` добавлены в run №193.

### Следующий инструментальный шаг: полный indexed writer helper и index providers (2026-12-15)

- [x] `trace_ndtp_callback_registration.py` теперь печатает все инструкции helper-ов `0x08055A5C` и `0x08055C0C`, все их STR/STM stores (включая малые offsets), а также прямые caller contexts для `0x08055CD2`, `0x08055A5C`, `0x08041FD0`, `0x08041F92`.
- [x] Commit: `06c5a5b68417ae401b91851370bdb69559085520` (`Print full indexed writer helper and trace index-provider callers`).
- [x] Actions run №193 / ID `49607354151` создан на этом commit; последняя проверка `queued`, artifact пока отсутствует.
- [ ] После завершения run №193 установить все memory writes helper-а `0x08055A5C` и `0x08055C0C`; проследить callers `0x08041FD0` и доказать/опровергнуть передачу `R0=0x20014EB8`, `R1=45`.
### Новые результаты продолжения после run №112 (2026-12-14)

- [x] Скачан и распакован artifact run №112 (`gd32f450-analysis-report`, ID `16800351926`); прочитаны `callback-field-writers.md`, `callback-registration-trace.md`, `event-flag-efd1-trace.md`, `global-20002c51-trace.md` и `dispatch-chain-trace.md`.
- [x] Найден реальный конструктор глобального объекта диспетчера: `0x08051FD6`. Он выделяет/инициализирует объект, сохраняет его адрес в глобальную ячейку `0x200148B4`, затем записывает три callback/handler аргумента в `[object+0x58]`, `[object+0x5C]`, `[object+0x60]` через `STM` в `0x08052018`.
- [x] Найден единственный прямой caller конструктора в анализируемом образе: `0x0804A17E -> 0x08051FD6`. Перед вызовом `R1=0x0804FD5D`, `R2=0`, `R0` формируется через ADR на область рядом с `0x0804A1A4`. Конструктор копирует `R1` в `R6`, затем сохраняет `R6` в поле `object+0x5C`.
- [x] Dispatcher `0x0805315C` загружает `R4=[0x200148B4]`; его `BLX [R4+0x5C]` в `0x080531DA..0x080531DE` поэтому для этого глобального объекта вызывает `0x0804FD5C` (Thumb pointer `0x0804FD5D`).
- [x] Это исправляет прежнюю гипотезу: семейство descriptor-записей `0x0805C624..` с указателем `0x08053225` нельзя отождествлять с полем `+0x5C` объекта `0x200148B4`. Доказанный constructor path записывает туда `0x0804FD5D`, а не `0x08053225`.
- [x] Callback `0x0804FD5C` начинает с чтения глобального `0x200148B4`, формирует локальный буфер и вызывает `0x08020630`, `0x08023BB0`, `0x0804ACAE`; в показанном участке он не читает `0x20002C51` и не пишет `0x20014960`. Следовательно, нельзя считать этот dispatcher/callback доказанным источником selector для NDTP.
- [x] Уточнены условия записей `0x20014960`: `0x0802C80E` пишет 30 после проверок `0x20017A68 != 0` и `byte[0x20014EB8+0x5BA] <= 1`; `0x0802C83A` пишет 7, если `byte[0x20013E6E] == 1` (структурное смещение от `0x20013C78` + `0x1F6`); `0x0803EB5A` пишет 7 в ветке, где `byte[0x20014EB8+0x5BA] == 0`, после вызова `0x0804A14C`.
- [x] Ветка `0x0803EF6E` пишет служебный код 31 только если `0x2001EFD1 == 1`; затем основной обработчик позже проверяет `0x20014960 <= 28` перед записью в `object+0x5DE`. Значение 31 не проходит gate.

### Следующие действия после нового результата

- [ ] Проследить callback `0x0804FD5C` до конца, выяснить назначение буфера/передаваемых данных и установить, как этот dispatcher связан (или не связан) с NDTP builder.
- [ ] Проследить всех caller-ов/переходы к функциям `0x0802C7D4` и `0x0803EAE0`; определить пользовательские/системные события, которые приводят к значениям 30 и 7.
- [ ] Проследить все функции, меняющие `0x20002C51`, и выяснить, какая из них должна срабатывать до NDTP builder в сценарии пустого MSG. Не считать callback `0x08053224` частью найденного dispatcher, пока не найдена отдельная доказанная цепочка вызова.
- [ ] Проверить, является ли `0x0803EB5A` реальным источником допустимого сообщения 7 для того же экземпляра объекта, который читает NDTP builder; установить объектную идентичность между обработчиком `0x0803F04C` и builder `0x08034032`.
- [ ] Построить call graph и CFG вокруг `0x0803EAE0..0x0803F1F2`, `0x0802C7D4..0x0802C872`, `0x0804A164..0x0804A1A0` и `0x08051FD6..0x0805203E`.

### Уточнение связи event-handler с NDTP builder (2026-12-14)

- [x] В `0x0803EBF0` пролог устанавливает `R8=0x2001DF58`; запись кода сообщения в `0x0803F04C` выполняется по `[R8+0x5DE]`, то есть по адресу `0x2001E536` для этого обработчика.
- [x] NDTP builder `0x08034004` сохраняет входной `R0` в `R5` и читает байт по `[R5+0x5DE]` в `0x08034032`. Его известный caller `0x080437AE` передаёт `R0=R4` из task/state handler `0x08043710`.
- [ ] Критическое незакрытое доказательство: проследить, откуда scheduler вызывает `0x08043710`, какое значение получает `R4`, и подтвердить/опровергнуть `R4 == 0x2001DF58`. До этого нельзя считать, что запись event-handler и чтение builder относятся к одному объекту.
- [x] `0x0802C8CC` читает байт `0x20013C8D`, делает `LSLS #31` и при установленном bit0 вызывает `0x0803BF06` (установка `0x2001EFD1=1`), затем `0x080324C6`, `0x080536A8` и `0x08023BD0`. Инициализатор `0x08058E98` выставляет этот bit0 в 1; статически найденной последующей очистки этого байта в отчёте нет.
- [ ] Найти caller/планировщик `0x0802C8CC` и `0x0803EBF0`, установить, является ли это однократным startup-событием или повторным событием в рабочем цикле.
- [ ] Установить порядок между путём code 7 (`0x0803EAE0..0x0803EB7E`) и путём service code 31 (`0x0803EBF0..0x0803F1F2`) относительно вызова `0x08043710` / `0x08034004`.

### Результаты provenance run №114 (2026-12-14)

- [x] Run №114 / ID `49375050853` завершился `success`; job ID `151957957361`, все шаги включая новый `Trace message selector and dispatcher provenance` и `Build and validate separate fixed HEX` успешны.
- [x] Artifact `gd32f450-analysis-report`, ID `16800753649`, скачан и проверен; в нём появился `msg-dispatch-provenance.md`.
- [x] Новый отчёт подтвердил прямые переходы в основной обработчик `0x0803EBF0` из `0x08035A8E` и `0x0804F4FC`. Это два доказанных статических входа; контекст вызывающих функций пока не распечатан и является ближайшей задачей.
- [x] Прямой вызов `0x0804A14C` найден в `0x0803EB4C`; он устанавливает селектор 8 и запускает descriptor `0x0805C7B8`, где callback `+0x14` — `0x08043971` (Thumb entry `0x08043970`).
- [x] Для `0x0802C8CC`, `0x0804FD5C`, `0x08053224` и `0x08043970` линейный scan не нашёл прямых immediate call/jump ссылок. Это не исключает косвенный вызов/таблицу.
- [x] `0x08032FD0` имеет множество прямых вызовов/переходов, включая ветви меню/состояния. Он копирует четыре указателя из descriptor `[R0+0x18]` в `0x20002C80..` и затем вызывает функцию `[R0+0x14]`.
- [ ] Следующий шаг: распечатать контекст `0x08035A8E` и `0x0804F4FC`, восстановить входные аргументы и определить, какой из этих путей запускает `0x0803EBF0` перед NDTP builder.

### Следующий инструментальный шаг (2026-12-14, в работе)

- [x] Добавлен `firmware-analysis/trace_msg_dispatch_provenance.py` (commit `811c30afb70a917bcde0e05ae2636f2bf401c94a`). Скрипт строит список прямых call/jump ссылок на ключевые функции, печатает точные окна конструктора/диспетчера/selector callback, декодирует три descriptor record и проверяет сырые указатели.
- [x] Workflow обновлён, чтобы запускать новый trace и включать `msg-dispatch-provenance.md` в artifact (commit `39958db19c4cde28c8049eeaa6b285a08d274800`).
- [x] Run №113 / ID `49375037371` завершился `success` на SHA `811c30a`, до commit workflow `39958db`; поэтому он не содержит нового workflow-step. Новый шаг был проверен в run №114.
- [ ] Получить `msg-dispatch-provenance.md` из run, где workflow уже содержит новый шаг; сверить найденные callsites и descriptor fields.
- [ ] После анализа нового отчёта обновить этот журнал фактическим результатом, статусом run и новым следующим шагом.

### Расширение отчёта после run №114 (2026-12-14)

- [x] `trace_msg_dispatch_provenance.py` расширен контекстами двух прямых входов в `0x0803EBF0`, trigger-bit gate, code-7 producer, event gate, NDTP task handler и builder (commit `f4451cd8cc02f1450297a2cd61a092b8e09ef935`).
- [x] GitHub Actions run №115 / ID `49375392444` создан по push этого изменения и перешёл в `in_progress` (job `151959184678`); на последней проверке выполнялся шаг `Trace source byte 0x20002C51`, новый шаг provenance ещё ожидал очереди. Проверить завершение и прочитать новые контексты.
- [ ] По новым окнам установить, какой из прямых входов `0x08035A8E` / `0x0804F4FC` вызывает `0x0803EBF0`, какие аргументы/глобальные состояния у caller-а, и как это соотносится с `0x08043710` и builder.



### Результаты provenance run №115 (2026-12-15)

- [x] Run №115 / ID `49375392444` завершился `success`; job ID `151959184678`, все 18 основных шагов выполнены успешно, включая `Trace message selector and dispatcher provenance`, `Trace all message-code global writers and readers`, `Build and validate separate fixed HEX` и upload artifact.
- [x] Artifact `gd32f450-analysis-report`, ID `16799629017`, скачан и распакован; прочитан `msg-dispatch-provenance.md`. Commit анализируемого состояния: `f4451cd8cc02f1450297a2cd61a092b8e09ef935`.
- [x] Контекст прямого входа `0x08035A8E -> 0x0803EBF0`: перед tail-branch функция проверяет результат `0x08039DC4` и byte `[0x2001E274]`; если проверки проходят, byte очищается и управление передаётся main event handler. Контекст не устанавливает связь с task handler `0x08043710`.
- [x] Контекст второго входа `0x0804F4FC -> 0x0803EBF0`: переход выполняется после сравнений состояния, включая сравнение указателей `[0x2001....+0x20]` и `[0x2001DF58]`, а также проверки младших трёх бит byte по `[R5]`. Это отдельный статический вход; порядок вызова относительно NDTP task handler не установлен.
- [x] Main handler `0x0803EBF0` в прологе устанавливает `R8=0x2001DF58`; при допустимом коде записывает его в `[R8+0x5DE]` по адресу `0x0803F04C`. NDTP task handler `0x08043710` сохраняет входной объект в `R4` и вызывает builder `0x08034004` с `R0=R4` в `0x080437AE`; builder сохраняет его как `R5` и читает `[R5+0x5DE]` в `0x08034032`. Идентичность объектов всё ещё НЕ доказана: callers/scheduler для `0x08043710` не найдены.
- [x] Подтверждена раздельность producer-путей: `0x0803EB4C..0x0803EB5A` при `byte[0x20014EB8+0x5BA]==0` вызывает `0x0804A14C`, затем пишет `7` в `0x20014960`; service ветка main handler при `0x2001EFD1==1` очищает flag и записывает `31` в `0x20014960` в `0x0803EF6E`.
- [x] В main handler после записи 31 есть отдельная ветка: значение из `0x20014960` проверяется на `<= 28` перед копированием в `[0x2001DF58+0x5DE]` в `0x0803F01A..0x0803F04C`. Поэтому 31 не записывается этим обычным путём в `+0x5DE`. Это статически подтверждённый механизм пропуска обновления поля, но ещё не доказанная runtime-причина пустого NDTP MSG.
- [x] Run №115 сформировал `ASN_GD32F450_rev95_2026-11-09_FIXED.hex` и прошёл статическую валидацию; это существующий отдельный NAVSCR formatter patch. HEX не менялся в рамках расследования NDTP MSG; теста на физической плате/сервере нет.
- [ ] Следующее: найти всех callers и scheduler/table registrations для `0x08043710`, восстановить входной `R0` и доказать/опровергнуть `R4 == 0x2001DF58`. Затем установить порядок выполнения producer 7 / service 31 / task handler / builder. Не менять HEX до этого доказательства.



### Следующий проход: caller provenance NDTP task handler (2026-12-15)

- [x] После анализа run №115 расширен `firmware-analysis/trace_msg_dispatch_provenance.py`: добавлена цель `0x08043710` в прямой call/jump XREF, печать окон вокруг всех найденных прямых caller-ов и проверка выровненных raw pointer occurrences для `0x08043710/0x08043711`.
- [x] Commit скрипта: `357e929eace97847b7eeca29aadd1151a97c9ad1`.
- [x] GitHub Actions run №116 / ID `49469640741` создан на commit выше; на момент обновления плана статус `queued`, branch `main`. Проверить job steps и artifact после завершения.
- [ ] По отчёту run №116 определить, есть ли прямые callers task handler. Если нет — искать таблицы планировщика/регистрацию function pointer, а не считать отсутствие immediate BL доказательством отсутствия вызова.
- [ ] Установить фактический входной объект `R0` в `0x08043710`; лишь затем сравнить с `0x2001DF58`.



### Результаты caller provenance run №116 (2026-12-15)

- [x] Run №116 / ID `49469640741` завершился `success`; job ID `152286465118`, все 18 основных шагов успешны.
- [x] Artifact ID `16846302350`, файл `gd32f450-analysis-run116.zip`, скачан и распакован в `/tmp/fw116`; прочитан `msg-dispatch-provenance.md`.
- [x] Найден прямой caller NDTP task handler: `0x0804E2F0: BL 0x08043710`. Перед вызовом выполняется `MOV R0,R4`, то есть handler получает указатель из `R4` вызывающей функции. Это первый доказанный непосредственный источник входного R0.
- [x] Контекст caller показывает, что перед вызовом функция записывает вычисленный task/slot pointer в `[R4+0x60]`, затем проверяет `[R4+0x60]` и вызывает task handler для структуры с полями `+0x60`, `+0x64`, `+0x1B8`. Само значение R4 и его происхождение в отчёте ещё не восстановлены.
- [x] Следовательно, объект builder равен входному R4 этой функции, но тождество с `0x2001DF58` пока НЕ доказано. Нельзя считать, что handler `0x0803EBF0` пишет в тот же объект.
- [x] Raw aligned pointer scan не обнаружил literal `0x08043710/0x08043711` в Flash data; это не опровергает прямой BL caller, найденный в коде.
- [x] Отдельный HEX artifact из run №116 собран и прошёл статическую валидацию; это не означает исправление NDTP MSG и не является runtime-тестом. Исходный HEX не изменён расследованием.
- [x] Скрипт расширен до контекста caller `0x0804E2F0` от `-0x120` до `+0x60`, чтобы найти пролог и установить источник R4. Commit: `81491a89185dfb09c002d5c9566254ce74087c92`.
- [ ] Следующий Actions run №117 / ID `49470766975` создан push-коммитом `81491a89185dfb09c002d5c9566254ce74087c92`; на момент записи статус `queued`. После завершения прочитать расширенное окно функции вокруг `0x0804E2F0`, установить prologue/entry arguments и восстановить provenance R4. Затем сравнить с `0x2001DF58`.

### Результаты caller provenance run №117 (2026-12-15)

- [x] Run №117 / ID `49470766975` завершился `success`; job ID `152290247372`, все шаги job завершились успешно, включая provenance trace, статическую сборку/валидацию отдельного FIXED HEX и upload artifact.
- [x] Artifact `gd32f450-analysis-report`, ID `16847724933`, скачан как `gd32f450-analysis-run117.zip`, распакован в `/tmp/fw117`; прочитан `msg-dispatch-provenance.md`. Анализируемый commit: `81491a89185dfb09c002d5c9566254ce74087c92`.
- [x] Расширенное окно `0x0804E1D2..0x0804E350` подтвердило, что `R4` используется как базовый указатель структуры: чтения/записи `[R4+0x60]`, `[R4+0x64]`, `[R4+0x1B8]`, `[R4+0x6C4]`; вычисление task/slot pointer выполняется как `R4 + (3*index)*4`. Перед `BL 0x08043710` выполняется `MOV R0,R4`.
- [ ] Важное ограничение: окно начинается на `0x0804E1D2` и не содержит пролога/точки входа функции. Поэтому происхождение R4 (входной аргумент или локально вычисленный указатель) всё ещё НЕ установлено; тождество с `0x2001DF58` также не доказано.
- [x] Отдельный FIXED HEX снова был собран и статически проверен в Actions; расследование NDTP MSG не меняло исходный HEX и не является runtime-тестом.
- [x] Следующий анализ расширяет caller window с `-0x120` до `-0x300`, чтобы захватить пролог функции и возможное установление R4. Изменение скрипта `firmware-analysis/trace_msg_dispatch_provenance.py` отправлено отдельным commit (см. следующий run).
- [x] Commit расширенного скрипта: `05b460232fc68f5e33ac282c852219fd5dc29c83` (`Expand NDTP caller window to recover function entry`). Actions run №118 / ID `49554285672` создан на этом commit; на момент обновления плана статус `queued`, conclusion отсутствует. Проверить завершение, job steps и artifact.
- [ ] Следующий Actions run после commit скрипта должен завершиться, после чего изучить `msg-dispatch-provenance.md`: найти entry/prologue функции, определить, откуда загружается R4, затем найти caller-ы этой функции и проследить переданный аргумент до глобального объекта или RAM allocation.

### Результаты caller provenance run №118 (2026-12-15)

- [x] Run №118 / ID `49554285672` завершился `success`; job ID `152576558365`, все 18 рабочих шагов завершены успешно.
- [x] Artifact `gd32f450-analysis-report`, ID `16886760488`, скачан как `gd32f450-analysis-run118.zip`, распакован в `/tmp/fw118`; изучен `msg-dispatch-provenance.md`. Анализируемый commit: `05b460232fc68f5e33ac282c852219fd5dc29c83`.
- [x] Окно `0x0804DFF0..0x0804E350` подтвердило использование `R4) как базового указателя крупной структуры; в районе `0x0804E2F0` структура читается/пишется по смещениям `+0x60`, `+0x64`, `+0x1B8`, `+0x6C4`; перед вызовом `0x08043710` выполняется `MOV R0,R4`.
- [ ] Пролог и точка входа содержащей функции не установлены: начало расширенного окна содержит сомнительно декодируемые участки/литералы; нельзя объявлять ранние инструкции прологом и нельзя делать вывод об источнике R4. Связь R4 с `0x2001DF58` по-прежнему не доказана.
- [x] Отдельный FIXED HEX собран и статически проверен; к исправлению NDTP MSG это не относится. Исходный HEX не изменён, runtime-проверки нет.
- [x] Следующий анализ расширяет окно до `-0x600..+0x60`; commit скрипта: `64a9778a9b289a73ab61ec0c235fd1239d440e0b` (`Expand NDTP caller window to locate function prologue`).
- [ ] Проверить следующий Actions run и artifact; установить корректную границу функции по control-flow/ссылкам, а не только по линейному декодированию. Затем восстановить аргумент R4 от точки входа к caller-у.

### Результаты caller provenance run №119 (2026-12-15)

- [x] Run №119 / ID `49555942773` завершился `success`; job ID `152582391610`, все 18 основных шагов успешны. Анализируемый commit: `64a9778a9b289a73ab61ec0c235fd1239d440e0b`.
- [x] Artifact `gd32f450-analysis-report`, ID `16887795662`, скачан как `gd32f450-analysis-run119.zip`, распакован в `/tmp/fw119`; прочитан `msg-dispatch-provenance.md`.
- [x] Окно `0x0804DCF0..0x0804E350` показывает, что `R4` уже используется как база структуры задолго до `BL 0x08043710`; обращения включают `+0x60`, `+0x64`, `+0x1B8`, `+0x6C4`. Вызов по-прежнему передаёт этот указатель через `MOV R0,R4`.
- [ ] Происхождение R4 всё ещё не установлено: окно начинается внутри уже выполняющейся функции; до `0x0804DCF0` не попали точка входа и сохранение/инициализация регистра. Участок `0x0804DF74..0x0804E02E` содержит декодирование, похожее на literal/data pool, поэтому линейные инструкции в нём нельзя считать кодом без CFG.
- [x] Run №119 не изменял исходный HEX; отдельный FIXED HEX в artifact относится к предыдущему NAVSCR formatter patch и не исправляет/не подтверждает NDTP MSG.
- [ ] Следующий шаг: восстановить границы функции и control-flow до `0x0804E2F0`, определить где R4 впервые загружается/получается, найти callers функции и проследить переданный аргумент до источника. Проверить идентичность с `0x2001DF58` только по фактической цепочке данных.

### Следующий инструментальный шаг после run №119 (2026-12-15)

- [x] Скрипт `firmware-analysis/trace_msg_dispatch_provenance.py` расширен: окно caller-а `0x0804E2F0` увеличено с `-0x600..+0x60` до `-0x1000..+0x60`, чтобы захватить возможный пролог/инициализацию R4. Commit: `3fcb0f8847403c6360247dd45beba815f39403ae`.
- [x] Actions run №120 / ID `49560819513` создан на commit `3fcb0f8847403c6360247dd45beba815f39403ae`; на момент записи статус `queued`, conclusion отсутствует.
- [ ] После завершения проверить все job steps и artifact; в новом отчёте найти достоверную границу функции по ветвлениям/call xrefs, затем проследить первую запись R4 и callers.
- [ ] Если и окно `-0x1000` не включает entry, не расширять окно вслепую: сначала определить функцию по CFG и анализу ветвей/таблиц.

### Результаты caller provenance run №120 (2026-12-15)

- [x] Run №120 / ID `49560819513` завершился `success`; job ID `152599722844`, все 18 основных шагов успешны. Анализируемый commit: `3fcb0f8847403c6360247dd45beba815f39403ae`.
- [x] Artifact `gd32f450-analysis-report`, ID `16888214783`, скачан как `gd32f450-analysis-run120.zip`, распакован в `/tmp/fw120`; прочитан `msg-dispatch-provenance.md`.
- [x] Окно `0x0804D2F0..0x0804E350` показывает, что `R4` используется уже с первой распечатанной инструкции `0x0804D2F6` (чтение `[R4+0x6B4]`); до этого окна точка входа/установка R4 всё ещё не попали. Значит увеличение линейного окна само по себе не выявило происхождение указателя.
- [x] В `0x0804D2F2` находится `BL 0x080416A4`, затем продолжается использование той же базы R4. Это call-site внутри уже работающего контекста; он не доказывает, что `0x080416A4` инициализирует R4.
- [ ] Следующий шаг — не увеличивать окно вслепую: определить фактическую границу функции вокруг диапазона `0x0804D2F0..0x0804E60C` по ветвям, входящим ссылкам и прологу; найти кандидаты прологов до `0x0804D2F2`, затем проверить прямые callers найденной точки входа и поток R4. Связь с `0x2001DF58` пока не доказана.
- [x] Исходный HEX не изменён; отдельный FIXED HEX в artifact не является исправлением NDTP MSG и не прошёл runtime-тест на плате.

### Поиск границы функции и prologue candidates (2026-12-15)

- [x] После run №120 скрипт дополнен эвристическим выводом кандидатных прологов до caller-а: ищутся `PUSH/STMDB` с сохранением `R4`, для каждого выводятся следующие инструкции и найденные прямые входящие call/jump ссылки. В отчёте явно указано, что это кандидаты, а не доказанные границы функций из-за возможных literal pools.
- [x] Окно caller-контекста увеличено до `-0x2000..+0x60`. Commit: `29dcdc13511a67aa7cd78adb0b91feed38740ea9`.
- [x] Actions run №121 / ID `49561308072` создан на commit `29dcdc13511a67aa7cd78adb0b91feed38740ea9`; на момент записи статус `queued`, conclusion отсутствует.
- [ ] После завершения проверить artifact и использовать prologue candidates вместе с входящими ссылками/ветвями, чтобы выбрать реальную точку входа. Затем проследить R4 от точки входа и найти caller-ы этой функции.
- [ ] Не считать простое совпадение `PUSH {R4,...}` доказательством пролога и не считать отсутствие прямых ссылок доказательством отсутствия косвенного вызова.

### Результаты caller provenance run №121 (2026-12-15)

- [x] Run №121 / ID `49561308072` завершился `success`; job ID `152601462887`, все 18 основных шагов успешны. Анализируемый commit: `29dcdc13511a67aa7cd78adb0b91feed38740ea9`.
- [x] Artifact `gd32f450-analysis-report`, ID `16889117536`, скачан как `gd32f450-analysis-run121.zip`, распакован в `/tmp/fw121`; изучен `msg-dispatch-provenance.md`.
- [x] Найдена фактическая точка входа функции-владельца NDTP task handler: `0x0804CBB0`, пролог `PUSH.W {R4,R5,R6,R7,R8,SB,SL,FP,LR}`.
- [x] На входе функции `0x0804CBB6: MOV R5,R1`, `0x0804CBBC: MOV R4,R0`. Следовательно, `R4) в call-site `0x0804E2EE..0x0804E2F0` — сохранённый первый аргумент функции, а не указатель, вычисленный рядом с вызовом NDTP handler.
- [x] В `0x0804E2EE` выполняется `MOV R0,R4`, затем `BL 0x08043710`. Значит NDTP task handler получает именно первый аргумент функции `0x0804CBB0`.
- [x] Отчёт run №121 указывает единственный найденный прямой вход в `0x0804CBB0`: `0x0802DA5E`. Это следующий уровень provenance; сам аргумент R0 в caller-е пока не восстановлен.
- [ ] Не установлено, равен ли этот аргумент адресу `0x2001DF58`; объектная идентичность с event-handler объектом остаётся открытой.
- [x] Исходный HEX не изменён. FIXED HEX в artifact относится к отдельному NAVSCR formatter patch и не является исправлением NDTP MSG.

### Следующий шаг после run №121 — caller argument provenance

- [x] Скрипт `firmware-analysis/trace_msg_dispatch_provenance.py` дополнен поиском прямых callers функции `0x0804CBB0`, печатью контекста call-site и кандидатных прологов вызывающей функции. Commit: `c792c89ad4d91e9def6b40451388823a0dd73b9a`.
- [x] Actions run №122 / ID `49563962959` запущен на этом commit; статус при записи `queued`, conclusion ещё нет.
- [ ] После завершения run №122 проверить artifact, разобрать caller `0x0802DA5E`, определить, откуда формируется R0 и проследить его до глобального объекта/аллокации.
- [ ] Если R0 вычисляется через таблицу или косвенный вызов, установить фактический target/запись таблицы, не ограничиваться только immediate XREF.
- [ ] Сравнить доказанный указатель с `0x2001DF58`; лишь после этого объединять event-handler write `+0x5DE` и builder read `+0x5DE` в одну причинную цепочку.

### Результаты caller argument provenance run №122 (2026-12-15)

- [x] Run №122 / ID `49563962959` завершился `success`; job ID `152610965862`, все 18 основных шагов успешны. Анализируемый commit: `c792c89ad4d91e9def6b40451388823a0dd73b9a`.
- [x] Artifact `gd32f450-analysis-report`, ID `16891073412`, скачан как `gd32f450-analysis-run122.zip`, распакован в `/tmp/fw122`; изучен `msg-dispatch-provenance.md`.
- [x] Caller функции `0x0804CBB0` — tail-branch из `0x0802DA5E`, а не BL. Непосредственно перед ним caller формирует `R0=0x20015598` и `R1=0x20014EB8` инструкциями MOVW/MOVT в диапазоне `0x0802DA4E..0x0802DA5A`.
- [x] Функция `0x0804CBB0` сохраняет первый аргумент в R4; затем `0x0804E2EE: MOV R0,R4`, `0x0804E2F0: BL 0x08043710`. Следовательно, task handler получает объект с базой `0x20015598`.
- [x] Builder `0x08034004` читает `[R5+0x5DE]`; при доказанном входном указателе `0x20015598` это адрес `0x20015B76).
- [x] Это опровергает отождествление с объектом основного event handler: тот устанавливает R8=`0x2001DF58` и пишет в `0x2001E536` (`0x2001DF58+0x5DE`). Адреса объектов различаются; статически доказанной передачи указателя `0x2001DF58` в task handler по найденному пути нет.
- [ ] Причина пустого MSG всё ещё не установлена: нужно найти writer(ы) поля `0x20015B76`, проверить его инициализацию/сброс и runtime-порядок перед builder.
- [x] Исходный HEX не изменён; отдельный FIXED HEX не относится к исправлению NDTP MSG.

### Следующий узкий анализ после run №122

- [x] Скрипт `firmware-analysis/trace_msg_dispatch_provenance.py` дополнен полным перечислением всех декодированных memory operands со смещением `+0x5DE` и окном формирования константы `0x20015598`. Commit: `2587abbcadb6e90c1e4f7fa6030cd3aa811ef82e`.
- [x] Actions run №123 / ID `49564396300` запущен на этом commit; статус при записи `queued`, conclusion ещё нет.
- [ ] После завершения проверить artifact и установить все места чтения/записи `+0x5DE`; отдельно оценить корректность линейного Thumb decode и исключить literal/data участки.
- [ ] Проследить все явные упоминания/формирования базы `0x20015598`; найти конструктор, инициализацию и записи поля по смещению `+0x5DE`.
- [ ] Если поле заполняется через копирование/структурный DMA/указатель из таблицы, проследить источник указателя и длину копирования.
- [ ] Сопоставить найденных writer-ов с вызовом task handler `0x08043710` и builder `0x08034004`; не использовать записи в `0x2001E536` как доказательство заполнения `0x20015B76`.


### Текущая рабочая задача — продолжить отсюда

- [ ] Расшифровать контекст функций вокруг всех семи записей 0x20014960: аргументы, предшествующие инструкции, условия ветвления, вызывающие функции и назначение значений; не делать вывод только по адресу STRB.
- [ ] Восстановить control-flow graph для 0x0803EDxx–0x0803F7xx и определить, какие ветви способны перезаписать значение после callback 0x08053224.
- [ ] Найти конструктор/источник объекта, который приходит в 0x080531DE в R4; проследить запись указателя в [object+0x5C] и доказать идентичность объекта с записью из таблицы 0x0805C624.
- [ ] Связать регистрацию и фактический вызов callback с веткой, которая обрабатывает событие и формирует NDTP-пакет; отдельно проверить порядок относительно builder 0x08034004 и чтения +0x5DE в 0x08034032.
- [ ] Сопоставить статические пути с наблюдением на устройстве: снять значения 0x20002C51, 0x20014960, 0x2001EFD1, 0x20013C8D, [object+0x5DE] непосредственно перед сборкой/отправкой NDTP.
- [ ] После доказательства причинной ветки предложить минимальный патч и отдельные тесты граничных значений; не подменять маркер 30/31 кодом сообщения без доказательства.

### Состояние прошивки

- FIXED HEX для прежней ошибки NAVSCR lookup продолжает собираться и проходить статическую проверку в Actions. Run №112 подтвердил read-back Intel HEX, checksums и неизменность байтов вне patch-site.
- Это отдельный патч форматтера NAVSCR, а не исправление текущей причины пустого NDTP MSG.
- [ ] Проверить FIXED HEX на физической плате и сетевом тракте; подтверждения такого теста в текущих данных нет.
- [ ] Не менять исходный HEX и не объявлять проблему MSG исправленной до доказательства и runtime-теста.

---

Обновлено: 2026-12-14  
Основная ветка: `main`

## Цель

Восстановить причину отказа NAVSCR/NDTP в сборке 2026 года, проверить подготовленный исправленный HEX, а затем доказать полный путь сформированного сообщения до модема (`AT+CIPSEND`) и приёма сервером. Статический анализ не считать доказательством работы на устройстве.

## Что уже сделано

### 1. Исходные данные и сравнение сборок — готово

В репозитории сохранены исходные Intel HEX:

- `firmware-analysis/ASN_GD32F450_rev95_2025-07-14.hex` — рабочая сборка 2025 года.
- `firmware-analysis/ASN_GD32F450_rev95_2026-11-09.hex` — исходная сборка 2026 года.
- `firmware-analysis/ASN_GD32F450_rev95_2026-11-09_FIXED.hex` — отдельный вариант с патчем; оригинал не заменён.

Скрипт `firmware-analysis/analyze.py` сравнивает образы, диапазоны байтов и выполняет Thumb-скан. Сводные выводы см. в `firmware-analysis/hex-diff-report.md` и `firmware-analysis/formatter-lookup-comparison.md`.

### 2. Дефект NAVSCR lookup — подтверждён статическими данными

- Форматтер 2025: `0x08038B4C`; использует Flash-таблицу `0x080518A4`, 28 записей по 16 байт, поля указателей `+8` и `+12`, проверяет индекс.
- Форматтер 2026: `0x08033EF8`; строит RAM-адрес `0x200000F0` и загружает 32-битный указатель по индексу `message_code - 1`.
- В 2026 сохранена корректная Flash-таблица из 28 записей по адресу `0x0805C144`.
- Область RAM `0x200000F0..0x2000015F` входит в другой стартовый глобальный RAM-образ. Восстановление содержимого показывает 0 совпадений из 28 с ожидаемыми строковыми указателями; там встречаются адреса кода, нули и иные значения.
- Первые слова этой области также используются ISR как callback-указатели. Это подтверждает конфликт назначений адресов в статической модели.

Подробности: `firmware-analysis/formatter-lookup-comparison.md`, `firmware-analysis/ram-table-xrefs.md`, `firmware-analysis/startup-data-decode.md`, `firmware-analysis/table-migration-analysis.md`.

### 3. Отдельный FIXED HEX — создан и статически проверяется

Скрипт `firmware-analysis/patch_firmware.py`:

- собирает 28 указателей из Flash-записей `0x0805C144`, поле `+8`;
- размещает таблицу в `0x0800F100`;
- размещает проверяющий helper в `0x0800F200`;
- перенаправляет lookup в форматтере с участка `0x08033F04` к helper и возвращается к `0x08033F16`;
- принимает коды 1–28, для нулевого и недопустимого кода использует строку-заполнитель `0x0805F134`;
- проверяет, что исходные байты за пределами patch-site не изменились.

Результаты: `firmware-analysis/fixed-hex-validation.md` и `firmware-analysis/ASN_GD32F450_rev95_2026-11-09_FIXED.hex`.

**Ограничение:** это статическая проверка файла. Исправление ещё не подтверждено на физической плате GD32F450, модеме и сервере.

### 4. Сетевой тракт — частично исследован

Установлены статические точки:

- NDTP task handler: `0x08043710`.
- Packet builder: `0x08034004`, вызывается из task handler.
- NAVSCR QUERY formatter: `0x08033EF8`, вызывается builder.
- В 2026 строка команды `AT+CIPSEND=%u,%u` находится по `0x08062010`.
- Код формирует её адрес около `0x0804E328` и вызывает modem TX helper `0x0804E800`.
- Helper `0x0804E800` содержит диагностический текст `TX: `.

Пока НЕ доказано, что конкретный буфер, созданный NDTP builder, передаётся в socket/queue и затем в CIPSEND. Наличие команды CIPSEND в прошивке не доказывает доставку конкретного NAVSCR сообщения.

Подробности: `firmware-analysis/call-path-2026.md`, `firmware-analysis/modem-send-path.md`, `firmware-analysis/cipsend-transport-comparison.md`, `firmware-analysis/network-path-findings.md`.

Для следующего шага добавлен узконаправленный скрипт `firmware-analysis/trace_transport_path.py`. Он извлекает прямые BL/BLX call-sites к известным узлам и дизассемблирует окна вокруг NDTP builder, task handler, `0x08044E24` и modem TX helper `0x0804E800`. Workflow дополнен запуском этого скрипта и включением `transport-path-trace.md` в artifact.

## Как получить результаты и повторить анализ

### Локально

Из корня репозитория:

```bash
python -m pip install intelhex capstone
python firmware-analysis/analyze.py
python firmware-analysis/trace_ram_table.py
python firmware-analysis/deep_ram_trace.py
python firmware-analysis/decode_startup_data.py
python firmware-analysis/patch_firmware.py
```

Скрипты создают отчёты в `firmware-analysis/`. Для запуска эмулятора из `emulate_startup_data.py` дополнительно требуется Unicorn Engine (`unicorn`); текущий GitHub Actions workflow его не устанавливает и этот скрипт не запускает.

### Через GitHub Actions

1. Открыть вкладку **Actions** репозитория.
2. Выбрать workflow **Firmware static analysis (xref pass)**.
3. Открыть успешный запуск и раздел **Artifacts**.
4. Скачать архив `gd32f450-analysis-report`.

Workflow запускается при изменениях в `firmware-analysis/**` или в самом workflow-файле, а также вручную через **Run workflow**. В архив входят автоматические отчёты и FIXED HEX. В текущей конфигурации artifact хранится 30 дней; это временный результат, не постоянная история в Git.

### Уже проверенные запуски на момент обновления

- Run `49014189631`: завершён успешно; artifact `gd32f450-analysis-report` существует, на момент проверки не истёк.
- Run `49014967199`: основные этапы сравнения, xref, deep trace и startup decode завершились успешно; этап сборки/валидации FIXED HEX ещё выполнялся, upload artifact ожидал завершения. Не считать этот запуск успешным до финального статуса.

## План дальнейшей работы

### Этап A — закрыть воспроизводимость и согласованность отчётов

- [ ] Дождаться финального статуса run `49014967199` и проверить наличие свежего artifact.
- [ ] Проверить новые workflow runs #67 (`49019139754`) и #68 (`49019151546`), запущенные после добавления transport trace.
- [ ] Сверить выводы генераторов с сохранёнными Markdown-отчётами.
- [x] Исправить устаревшее утверждение в `ram-table-xrefs.md`: теперь оно явно помечено как историческое состояние до появления FIXED HEX.
- [x] Добавить ссылку на корневой `PLAN.md` в `firmware-analysis/README.md`.
- [ ] Проверить остальные отчёты на аналогичные устаревшие формулировки.
- [ ] Решить, какие generated reports хранить постоянно в Git, а какие оставлять только как Actions artifacts.

### Этап B — проследить NDTP payload до CIPSEND (следующая основная задача)

- [ ] Дизассемблировать только нужные окна и callers, не повторять полный анализ образа.
- [ ] Для `0x08034004` определить аргументы, выходной буфер, длину и формат возвращаемого результата.
- [ ] Проследить вызов `0x08044E24` из task handler и его downstream calls.
- [ ] Исследовать queue/socket state: функции постановки в очередь, копирования, владения буфером, длины и идентификатора соединения.
- [ ] Проследить, где формируется аргумент длины для `AT+CIPSEND` и какой указатель/буфер передаётся в modem TX helper `0x0804E800`.
- [ ] Сопоставить 2025 и 2026 реализацию только для найденных функций и структур.
- [ ] Зафиксировать доказанные переходы с адресами call-site, регистрами/аргументами и оговорками по indirect calls.

### Этап C — проверить FIXED HEX

- [ ] Независимо перепроверить patch-site, helper, таблицу, Thumb branch targets и сохранение регистров/флагов по ABI и реальному caller context.
- [ ] Проверить, что диапазоны `0x0800F100` и `0x0800F200` не пересекаются с любыми startup/boot данными и другими объектами.
- [ ] Проверить все коды 0, 1, 28, 29 и граничные значения на эмуляции/модели.
- [ ] После статической проверки выполнить испытание на плате: NAVSCR коды 1–28, некорректные коды, стабильность ISR/callback и отсутствие hard fault.
- [ ] Проверить фактическую отправку и приём на сервере; сохранить лог UART/модема и серверный лог.

### Этап D — закрепить окончательный результат

- [ ] Обновить README и этот план фактическими результатами тестов.
- [ ] Не объявлять FIXED рабочим до подтверждения на устройстве и сервере.
- [ ] Сохранить контрольные суммы оригинального и исправленного HEX, версии инструментов и commit SHA анализа.

## Критерии завершения

1. Причина ошибки NAVSCR подтверждена адресами, данными и воспроизводимым тестом.
2. Путь от NDTP builder до CIPSEND доказан по указателям, длинам и queue/socket переходам.
3. FIXED HEX проходит статическую проверку и тесты на целевом GD32F450.
4. Есть подтверждение, что сервер принимает ожидаемое сообщение.
5. Все команды, отчёты, артефакты и контрольные суммы доступны из репозитория или постоянного архива.


### Исправление падения анализатора (2026-12-15)

- [x] Проверен Actions run №123 / ID `49564396300`, commit `2587abbcadb6e90c1e4f7fa6030cd3aa811ef82e`: job `152612501858` завершился `failure`.
- [x] Установлена точная причина: `firmware-analysis/trace_msg_dispatch_provenance.py:226` обращался к `x.operands` у псевдоинструкции Capstone в режиме `SKIPDATA`; Capstone выбросил `CsError: CS_ERR_SKIPDATA`. Шаг 15 упал; последующие шаги и artifact upload были пропущены.
- [x] В скрипт добавлена проверка `if not x.id: continue` перед разбором операндов. Это исключает SKIPDATA pseudo-instructions из сканирования memory operands; обычные декодированные инструкции продолжают анализироваться.
- [x] Исправление сохранено commit `63b702c3ed1aad1bfac2ebe8f30c57790d84079c` в `firmware-analysis/trace_msg_dispatch_provenance.py`.
- [x] Предыдущий успешный run №121 / ID `49561308072` имеет artifact `16889117536`; artifact скачан для последующего анализа. Это run на SHA `29dcdc13511a67aa7cd78adb0b91feed38740ea9`, до исправления SKIPDATA.
- [x] Run №122 / ID `49563962959` завершился `success`, artifact `16891073412`; он содержит результаты до последнего изменения анализатора.
- [ ] Проверить новый Actions run, автоматически запущенный commit `63b702c3...`: убедиться, что шаг 15 проходит, все последующие шаги завершаются и artifact загружается.
- [ ] После успешного запуска прочитать новый `msg-dispatch-provenance.md`, проверить field +0x5DE references и обновить выводы по происхождению task object.
- **HEX не изменялся.** Исправлен только Python-анализатор; причина пустого NDTP MSG не установлена и runtime-тест не выполнен.


### Run №124 — SKIPDATA guard исправлен, скан +0x5DE получен (2026-12-15)

- [x] Run №124 / ID `49568628746`, commit `63b702c3ed1aad1bfac2ebe8f30c57790d84079c`: job `152627695630` завершился `success`; все 18 основных шагов workflow успешны, включая шаг 15 `Trace message selector and dispatcher provenance`.
- [x] Artifact `16893423609` (`gd32f450-analysis-report`) скачан и распакован; отчёт `msg-dispatch-provenance.md` прочитан.
- [x] Новый скан decoded memory operands с displacement `+0x5DE` обнаружил ровно две инструкции: `0x08034032: ldrb.w r0, [r5, #0x5de]` (NDTP builder читает поле) и `0x0803F04C: strb.w r0, [r8, #0x5de]` (event handler записывает поле).
- [x] Это подтверждает статические read/write sites, но НЕ доказывает, что R5 и R8 содержат один и тот же runtime pointer.
- [x] В том же отчёте показан entry `0x0804CBB0`: он сохраняет входной R0 в R4; отдельный call-site `0x0802DA5E` передаёт туда R0=`0x20015598`, R1=`0x20014EB8`. Это отдельная доказанная передача аргументов в `0x0804CBB0`; пока не установлено, что она связана с caller `0x0804E2F0` или NDTP object, не объединять эти цепочки.
- [ ] Следующий шаг: определить реальную границу/entry функции, содержащей `0x0804E2F0`, по CFG и входящим xrefs, затем проследить R4 до `MOV R0,R4; BL 0x08043710`. Отдельно установить, совпадает ли объект с базой `0x2001DF58` (R8 в event handler).
- **HEX не изменялся.** Run №124 только исправляет/выполняет статический анализ; runtime причина пустого MSG не доказана.


### Продолжение трассировки R4 в NDTP caller (2026-12-15)

- [x] Повторно проверен контекст run №124: функция `0x0804D190` получает R1 из caller `0x0804CBB0`; при входе `0x0804D190` R4 копируется из R1. По caller chain исходное значение R1 соответствует `0x20014EB8`.
- [x] Найдено важное переопределение R4 внутри этой функции: `0x0804DF12: movw r4,#0xF128`; `0x0804DF1A: movt r4,#0x2001`. Поэтому входное значение `0x20014EB8` нельзя автоматически переносить на call-site `0x0804E2F0`.
- [ ] Нужна проверка CFG: какие ветви входят в участок `0x0804E030..0x0804E2F0`, какие значения R4 достижимы на `0x0804E2F0`, и проходит ли путь через блок `0x0804DF12`.
- [x] Для этого добавлен отчётный блок с инструкциями, записывающими R4, и прямыми incoming branch refs к ключевым узлам; скрипт `trace_msg_dispatch_provenance.py` commit `ee8f8eaed02766567a7cb0c58bb4d7b0c999c78c`.
- [ ] Actions run №125 / ID `49571534072`, SHA `ee8f8eaed02766567a7cb0c58bb4d7b0c999c78c`: на момент записи `queued`. После завершения проверить artifact и CFG audit.
- **Исправление предыдущего промежуточного вывода:** адрес `0x20015496` пока НЕ подтверждён как фактический адрес чтения builder. Не считать объект builder равным `0x20014EB8` или `0x2001F128`, пока CFG не докажет значение R4 на конкретном call-site.
- **HEX не изменялся.** Текущий шаг — только статический анализ.


### Результат run №125 — R4 на вызове NDTP handler (2026-12-15)

- [x] Run №125 ID `49571534072`, SHA `ee8f8eaed02766567a7cb0c58bb4d7b0c999c78c`, conclusion `success`; все 18 основных шагов workflow завершились успешно.
- [x] Artifact `16893644002` скачан и проверен; `msg-dispatch-provenance.md` содержит CFG/R4 audit.
- [x] В функции, содержащей call-site `0x0804E2F0`, `R4` загружается константой `0x2001F128`: `0x0804DF12 movw r4,#0xF128`, `0x0804DF1A movt r4,#0x2001`. Далее до call-site регистр используется как база структуры: например `[R4+0x6C4]`, `[R4+0x60]`, `[R4+0x1B8]`; перед вызовом `0x08043710` выполняется `MOV R0,R4`. Вызываемые функции по ABI сохраняют callee-saved R4. Следовательно, вход NDTP task handler на этом call-site получает базу `0x2001F128`.
- [x] Адрес поля, читаемого builder по смещению `+0x5DE`, на этом пути: `0x2001F128 + 0x5DE = 0x2001F706`.
- [x] Известный event handler пишет `+0x5DE` относительно `0x2001DF58`, то есть `0x2001E536`. Это другой адрес. Предыдущая гипотеза, что этот writer напрямую наполняет поле NDTP builder, не подтверждается и должна считаться опровергнутой для данного caller path.
- [x] В отчёте среди всех декодированных операндов с displacement `+0x5DE` по-прежнему только две инструкции: read `0x08034032 [R5+0x5DE]` и write `0x0803F04C [R8+0x5DE]`. Другой декодированный writer для базы `0x2001F128` не найден. Это не исключает indirect writes, DMA, недекодированные участки или runtime aliasing, но статически пока не найдено.
- [ ] Следующий шаг: исследовать глобальный объект `0x2001F128` и все записи/инициализацию диапазона вокруг `0x2001F706`; найти, кто должен заполнять поле до builder, и проверить, не является ли оно нулевым из-за отсутствующей инициализации/неверного task path.
- **HEX не изменялся.** Это анализ адресов/потока данных, а не исправление MSG.


### Следующий проход — инвентаризация инициализации объекта NDTP MSG

- [x] Добавлен скрипт `firmware-analysis/trace_ndtp_msg_object.py`: перечисляет все декодированные обращения с displacement `+0x5DE`, пары MOVW/MOVT для базы `0x2001F128`, raw aligned Flash words и literal-pool refs для object/field addresses, а также печатает ключевые контексты.
- [x] Workflow дополнен шагом запуска скрипта и включением `ndtp-msg-object-trace.md` в artifact.
- Скрипт commit: `b9c4c0449be966fbca427caab9dffa5df380767b`.
- Workflow commit: `7a301b2b60b96b17c50b44ae0f26c7a8822d057c`.
- [ ] Новый Actions run после workflow commit: проверить статус, затем скачать artifact и определить, есть ли явные инициализаторы/записи к `0x2001F706` или только косвенные записи в объект.
- Цель: установить происхождение значения MSG для базы `0x2001F128`, прежде чем вносить любые изменения HEX.

- Триггерные Actions runs после двух push: run ID `49572172387` (script commit `b9c4c044...`, старый workflow) и run ID `49572194223` (workflow commit `7a301b2b...`, содержит новый шаг). На последней проверке оба `in_progress`; анализировать новый отчет из run `49572194223`.


### Результат run №127 — адрес поля подтверждён, источник записи не найден

- [x] Run №127 ID `49572194223`, SHA `7a301b2b60b96b17c50b44ae0f26c7a8822d057c`, success; job `152640456361`; artifact `16895953287` скачан и распакован в `/tmp/fw127`.
- [x] Новый отчёт `ndtp-msg-object-trace.md` декодировал 129,716 Thumb-инструкций. Подтверждена база NDTP-объекта `0x2001F128`; поле MSG `+0x5DE = 0x2001F706`.
- [x] Отчёт снова нашёл только две декодированные инструкции с displacement `+0x5DE`: read `0x08034032 [R5+0x5DE]`; write `0x0803F04C [R8+0x5DE]`. Второй адрес относится к базе `0x2001DF58`, поэтому это не прямая запись в `0x2001F706`.
- [x] Для объекта `0x2001F128` найдено множество прямых materializations и ссылок в коде; это большой глобальный объект/контекст, а не случайная локальная структура. Прямого aligned raw Flash pointer на базу/поле не найдено.
- [ ] Следующий шаг: межпроцедурный поиск функций, которым передают `0x2001F128` (R0-R3), и анализ bulk-copy/initializer/callback paths; затем проверить, не заполняется ли поле через generic structure copy или вычисляемый указатель. Нужен также runtime dump, если статическая трассировка не выявит setter.
- **HEX не изменялся.** Run artifact включает отдельный `*_FIXED.hex` от прежнего NAVSCR-патча; он не исправляет MSG.




### Результат run №133 — caller trace с callee-saved регистрами (2026-12-15)

- [x] Проверен Actions run №133 / ID `49576428877`, SHA `aa23aa3b8a2ab9cced57d057b26c65d1da76e3b1`: job `152655643259` завершился `success`; все 20 основных шагов успешны, включая шаг 17, artifact upload и отдельную валидацию FIXED HEX.
- [x] Artifact ID `16897951950` скачан в `/mnt/data/gd32f450-analysis-run133.zip`, распакован в `/tmp/fw133`; изучен `ndtp-object-callers.md`.
- [x] Новый сканер по-прежнему выдал 21 candidate BL. Он корректно учитывает callee-saved регистры в общем случае, но **не обнаружил известный call-site `0x0804E2F0 -> 0x08043710`**, хотя прежняя независимая трассировка доказывает `R4=0x2001F128` и `MOV R0,R4` непосредственно перед BL. Значит, текущий локальный линейный scanner неполон/непригоден как доказательство для этого call-site; нельзя делать вывод, что объект не передаётся.
- [x] Отчёт содержит ложноположительные кандидаты из-за прохода через unconditional branch/разные basic blocks; пример — фрагмент вокруг `0x0803EA8E`, где линейное окно пересекает ветви/эпилоги и считает устаревшее значение регистра аргументом последующих BL. Следовательно, 21 candidate не считать 21 подтверждённым caller.
- [x] Подтверждённый ранее факт остаётся: caller `0x0804E2F0` материализует базу `0x2001F128` в R4 (MOVW/MOVT около `0x0804DF12/0x0804DF1A`), затем перед `BL 0x08043710` копирует R4 в R0. Это отдельная адресная трассировка, более надёжная, чем heuristic output run133.
- [ ] Следующий шаг: прекратить расширять линейное окно. Сделать targeted CFG/basic-block trace только для функции, содержащей `0x0804E2F0`: восстановить реальную границу функции и предшествующий control flow, проследить R4 от MOVW/MOVT до MOV R0,R4 с учётом ветвей и calls; затем проверить callee `0x08043710` и вызов builder `0x08034004`. Параллельно анализировать writer/copy paths к адресу `0x2001F706`.
- **HEX не изменялся.** Run №133 — только статический анализ; NDTP MSG не исправлен и runtime-тест не выполнен.




### Run №136 — CFG v2 с literal-pool targets (2026-12-15)

- [x] Обновлён `trace_ndtp_targeted_cfg.py`: теперь call instructions идут по fall-through, а register-indirect `MOV PC,Rn` / TBB/TBH получают консервативный список in-range адресов, найденных в PC-relative literal loads.
- [x] Script commit: `08f4dfa1b4bd6dc4fc4cc49914b2dcb1a3cc636a`.
- [x] Проверен Actions run №136 / ID `49578275451`, SHA `08f4dfa1b4bd6dc4fc4cc49914b2dcb1a3cc636a`: job `152662256265`; на момент записи status `in_progress`, шаг 9 `Trace NDTP-to-modem transport path` выполнялся; новый targeted CFG — шаг 18, ещё не запущен.
- [ ] После завершения проверить шаг 18, artifact `ndtp-targeted-cfg.md`, reachability `0x0804E2F0`, значения R4/R0 и сохранить результат/ошибку с конкретным traceback.
- **HEX не изменялся.**

### Результат run №135 и разрешение indirect state dispatch (2026-12-15)

- [x] Run №135 ID `49577584191`, SHA `f6da0dce5a79e2814905b5b7b48c5e62002bb769`: все 21 основных шага workflow завершились успешно; job `152659771813`; artifact `16897748168` скачан и распакован в `/tmp/fw135`.
- [x] В `ndtp-targeted-cfg.md` первая версия CFG исследовала 82 instruction/state nodes, но не достигла `0x0804E2F0`. Причина видна в дизассемблировании функции: `0x0804D1FE: MOV PC,R1` — register-indirect state dispatch, который первая версия останавливала.
- [x] Проверен literal pool: `0x0804D204: LDR R1,[PC,#0xD6C]` читает слово по `0x0804DF74`, значение `0x0804D200`; далее `0x0804D208` сохраняет этот адрес в глобальный state slot `[SL]`, а `0x0804D1FE` позднее загружает его и выполняет переход. В этом же literal pool видны и другие адреса состояний, включая `0x0804D27E`, `0x0804D4F2`, `0x0804D426`, `0x0804D730`, `0x0804D472`.
- [x] Скрипт `trace_ndtp_targeted_cfg.py` расширен: собирает in-range code targets из PC-relative literal loads и использует их как консервативные варианты для `MOV PC,Rn` / TBB/TBH; BL/BLX явно идут только по fall-through. Новый commit скрипта `08f4dfa1b4bd6dc4fc4cc49914b2dcb1a3cc636a`.
- [ ] Проверить следующий Actions run (workflow step уже подключён): должен ли расширенный CFG пройти через state dispatch и достигнуть `0x0804E2F0`; если достигнет — проверить R4/R0. Литерал-цели — over-approximation, возможны ложные пути, поэтому при необходимости сузить targets по конкретному global slot.
- **HEX не изменялся.** Run №135 подтвердил ограничение первой версии CFG, а не опроверг прежний R4 dataflow.

### Переход на targeted CFG/dataflow для caller NDTP (2026-12-15)

- [x] По итогам run №133 прекращён поиск caller-ов расширенным линейным окном: он дал 21 candidate, пропустил известный вызов и включил ложноположительные результаты из-за пересечения ветвей/basic blocks.
- [x] Добавлен `firmware-analysis/trace_ndtp_targeted_cfg.py`, который строит достижимый instruction-level CFG от кандидата entry `0x0804D190` (PUSH prologue; direct incoming branch из `0x0804D0CE`), проходит conditional edges и fallthrough после BL, а также отслеживает значения R4/R0 до call-site `0x0804E2F0`. Учитывает сохранение R4 через BL по AAPCS; непрямые переходы TBB/TBH помечены как ограничения.
- [x] Добавлен workflow step `Trace NDTP caller with targeted CFG/dataflow` и artifact `ndtp-targeted-cfg.md`.
- [x] Скрипт commit `6a8da3e1ccf1debd0f130205f1b92c680dbfb10b`; workflow commit `f6da0dce5a79e2814905b5b7b48c5e62002bb769`.
- [ ] Проверить новый Actions run, особенно CFG root reachability и состояние R4/R0 на `0x0804E2F0`. Если target не достигнут, проверить функцию root/непрямые switch edges; если достигнут, зафиксировать, совпадает ли R4/R0 с `0x2001F128`.
- **HEX не изменялся.** Это новый статический анализ, не исправление NDTP MSG и не runtime-подтверждение.

### Расширение caller trace на callee-saved регистры (2026-12-15)

- [x] После run №132 установлено, что исходный сканер ограничивал окно 0x100 байт / 80 инструкций и поэтому не доходил от materialization `R4=0x2001F128` в `0x0804DF12/0x0804DF1A` до вызова `0x08043710` около `0x0804E2F0`.
- [x] `trace_ndtp_object_callers.py` расширен: окно до 0x800 байт / 512 инструкций; pointer-copy tracking охватывает все регистры, включая R4-R11; после BL сохраняются R4-R11 согласно AAPCS и очищаются caller-saved R0-R3/R12/LR. В отчёт добавляется список регистров, удерживающих pointer на call-site.
- [x] Изменение сохранено commit `aa23aa3b8a2ab9cced57d057b26c65d1da76e3b1`. HEX не менялся.
- [ ] Проверить Actions run, автоматически запущенный commit `aa23aa3...`; приоритет — появился ли caller `0x0804E2F0 -> 0x08043710` в отчёте. Все новые кандидаты остаются эвристическими до CFG-проверки; расширенное линейное окно само по себе не доказывает достижимость.

### Следующий проход — функции, получающие указатель NDTP-объекта

- [x] Добавлен `firmware-analysis/trace_ndtp_object_callers.py`: локально отслеживает materialization `0x2001F128` через MOVW/MOVT и MOV, затем ищет прямые BL, где указатель находится в R0-R3; линейный проход останавливается на ветвлениях и вызовах.
- [x] Workflow включает этот анализ и artifact `ndtp-object-callers.md`.
- Скрипт commit: `a0c4f18067bf65fbf18a0d57d281f19a21e2b452`; исправление остановки на branch commit: `497a9b54fc0b96c0ce657274225faa0dfc9bb17b`; workflow commit: `90d7e6ac029db346db012b1037ed89cad3e93c45`.
- [ ] Проверить новый Actions run и список callee-функций, получающих object pointer; приоритет — setter/initializer, memcpy/memset и task/callback registrations.
- Ограничение: это локальная эвристика, не полноценный interprocedural dataflow; indirect calls и pointer storage требуют отдельного анализа.

- Workflow-triggered runs: `49572943140` (script commit, before workflow update), `49572981837` (branch-boundary fix), `49573003127` (workflow includes new step). Проверять результат прежде всего в run `49573003127`; на момент записи runs были `in_progress`.


### Исправление падения поиска caller-ов NDTP object (2026-12-15)

- [x] Проверен Actions run №130 / ID `49573003127`, commit `90d7e6ac029db346db012b1037ed89cad3e93c45`: job `152643337425` завершился `failure`; шаги 1–16 успешны, шаг 17 `Trace direct callers receiving NDTP object pointer` упал, последующие шаги и artifact upload пропущены.
- [x] Точная ошибка: `firmware-analysis/trace_ndtp_object_callers.py:71`, `KeyError: 'r0'`. Таблица `regids` строилась только по Capstone register IDs 1..31, тогда как ID регистров R0–R3 не попадали в этот диапазон. Ошибка в аналитическом скрипте, не в HEX и не в прошивке.
- [x] Исправлено построение `regids`: диапазон расширен до 1..255 с фильтром пустых имён, чтобы включить архитектурные register IDs R0–R15 и callee-saved регистры Capstone.
- [x] Исправленный скрипт сохранён отдельным commit; SHA commit: `8e9c9d1abda1dee2068a4d655ea3812538c91c18`.
- [ ] Проверить Actions run, запущенный этим commit: шаг 17 должен пройти; затем проверить вывод `ndtp-object-callers.md` и полный artifact. Если появится новая ошибка — читать traceback и исправлять по фактической причине.
- **HEX не изменялся.** Run №130 не создал artifact из-за ошибки; текущий commit меняет только Python-скрипт анализа.


### Повторная ошибка NDTP caller trace — run №131 (2026-12-15)

- [x] Проверен Actions run №131 / ID `49573902877`, commit `8e9c9d1abda1dee2068a4d655ea3812538c91c18`, job `152646560677`: шаги 1–16 успешны; шаг 17 `Trace direct callers receiving NDTP object pointer` завершился failure; шаги 18–20 пропущены, artifact не создан.
- [x] Точная ошибка: `trace_ndtp_object_callers.py:71`, `KeyError: 'r12'`. Предыдущее расширение register ID включило R0–R3, но код без проверки обращался к имени `r12`, которого нет в словаре Capstone под таким именем.
- [x] Исправлено удаление caller-saved регистров: теперь используется `regids.get(r)` и пропускается отсутствующий register ID, вместо обязательного индексирования словаря.
- [x] Скрипт commit: `cd942ae5a70d7105339d92f9c6851d3c97752fa9`.
- [ ] Проверить следующий Actions run: шаг 17 должен завершиться; проверить отчёт `ndtp-object-callers.md` и артефакт.
- **HEX не изменялся.**

### Результат run №132 — прямые callers NDTP-объекта (2026-12-15)

- [x] Проверен Actions run №132 / ID `49574431325`, commit `cd942ae5a70d7105339d92f9c6851d3c97752fa9`: job `152648473258` завершился `success`; все 20 основных шагов успешны, включая шаг 17 `Trace direct callers receiving NDTP object pointer`, последующие XREF, сборку/валидацию отдельного FIXED HEX и upload artifact.
- [x] Artifact `gd32f450-analysis-report`, ID `16897540785`, скачан в `/mnt/data/gd32f450-analysis-run132.zip`, распакован в `/tmp/fw132`; прочитан `ndtp-object-callers.md`.
- [x] Скрипт выдал 21 candidate direct BL, где по локальной эвристике адрес объекта `0x2001F128` присутствует в R0-R3. Среди них несколько вызовов `0x0804AD2C` из участка `0x0803EADE/0x0803EB14/0x0803EB6A`, где указатель явно переносится `MOV R0,R5` перед BL; остальные кандидаты требуют проверки CFG/аргументов и не должны считаться подтверждёнными только по этому отчёту.
- [x] Подтверждено ограничение текущего сканера: он отслеживает локальные MOVW/MOVT и MOV-копии, прямые BL и аргументы только в R0-R3; он не доказывает достижимость линейного фрагмента, не отслеживает pointer aliases через память и может выдавать ложные кандидаты при линейном дизассемблировании вокруг ветвей.
- [x] Ключевой caller NDTP task handler `0x0804E2F0` в список 21 не попал: объект `0x2001F128` удерживается в callee-saved R4, а перед вызовом `0x08043710` копируется `MOV R0,R4`. Это известный ранее caller path, который текущая эвристика R0-R3 не прослеживает от materialization в R4. Поэтому отчёт run132 не является исчерпывающим списком функций, получающих объект.
- [ ] Следующий шаг: расширить `trace_ndtp_object_callers.py` на отслеживание указателя в R4-R11 и его копирования в R0-R3 на реальных call-sites; отдельно обработать ветви/CFG, чтобы отфильтровать unreachable linear candidates. Приоритет — caller `0x0804E2F0 -> 0x08043710`, затем callee `0x0804AD2C` и другие setter/initializer-кандидаты. Проверить, есть ли запись в `0x2001F706` или generic copy/descriptor.
- [ ] После расширения проверить новый Actions run, скачать artifact, подтвердить конкретные инструкции и обновить этот журнал.
- **HEX не изменялся.** Run №132 проверил статические скрипты; он не исправляет NDTP MSG и не заменяет runtime-тест на плате.

### Исправление object provenance NDTP через caller CFG (2026-12-15)

- [x] Проверен run №136 / ID `49578275451`, commit `08f4dfa1b4bd6dc4fc4cc49914b2dcb1a3cc636a`: job `152662256265` завершился `success`; все 21 шага успешны. Artifact `16897578833` скачан в `/mnt/data/gd32f450-analysis-run136.zip`, распакован в `/tmp/fw136`.
- [x] `ndtp-targeted-cfg.md` достиг call-site `0x0804E2F0` по predecessor chain: `0x0804D190 → 0x0804D1FE (MOV PC,R1/state dispatch) → 0x0804D908 → 0x0804D92A → 0x0804E2E6 → 0x0804E2EE → 0x0804E2F0`. В этом достижимом пути нет записи в R4 после `0x0804D19E: MOV R4,R1`.
- [x] Выявлена ошибка прежнего вывода `R4=0x2001F128`: адрес получался из линейно декодированного `0x0804DF12/0x0804DF1A`, но эти MOVW/MOVT не находятся на CFG predecessor path к `0x0804E2F0`. Их нельзя считать runtime-достижимым определением R4. Предыдущий вывод о базе `0x2001F128` и поле `0x2001F706` отменён.
- [x] Восстановлена цепочка аргумента caller: `0x0802DA4E..0x0802DA5A` загружает `R0=0x20015598`, `R1=0x20014EB8` и tail-branches в `0x0804CBB0`; `0x0804CBB6: MOV R5,R1`; в decoded body `0x0804CBB0..0x0804D0FE` других записей в R5 не обнаружено; `0x0804D0CC: MOV R1,R5`; `0x0804D0CE: BL 0x0804D190`; `0x0804D19E: MOV R4,R1`. При условии общего frame (эпилог `0x0804D0FE: POP {...,PC}`) вход R1 в `0x0804D190` равен `0x20014EB8`.
- [x] Следовательно, на CFG-пути к `0x0804E2F0` R4 остаётся `0x20014EB8`; непосредственно перед вызовом `0x08043710` выполняется `MOV R0,R4`. NDTP builder получает базу `0x20014EB8` и читает MSG по адресу `0x20014EB8 + 0x5DE = 0x20015496`.
- [x] Исправлен `trace_ndtp_targeted_cfg.py`: отслеживает R1 вместе с R4/R0 и инициализирует R1 доказанным значением caller chain. Commit `d9998319dd2fa0eb55ba7ee3657e6b7946c55aef`; последующие исправления state unpack/report formatting: `6302221ec9dd3b0f17135c3045359f643b9afec9`, `fc1db1468f24ee43a86369d7b1875de9b95f2436`, `5bcb07d93fbb03ec1dd00e23edbf35221dcfb9b7`.
- [x] Переписан `trace_ndtp_msg_object.py` под CFG-grounded base `0x20014EB8` и поле `0x20015496`; commit `9a6131d1e06ff97bc66e6b963dcd0cfd19232b7e`; исправление окончания строк отчёта `6127e92a6053b6b6b6c620e253900a34209df237`.
- [x] Run №137 / ID `49580836810` завершился failure на шаге 18: `ValueError: too many values to unpack` при переходе state tuple с двух на три регистра. Это ошибка самого аналитического скрипта, не прошивки. Исправление включено в commit `6302221...`.
- [x] Runs №138–142 проверены: №138 ID `49580874658` success/job `152671605452`; №139 ID `49580982942` success/job `152672000043`; №140 ID `49581050377` success/job `152672251775`; №141 ID `49581093748` success/job `152672407905`, artifact `16900660682`; №142 ID `49581248654` success/job `152672953382`, artifact `16901025533`.
- [x] Run №141 artifact `16900660682` скачан в `/mnt/data/gd32f450-analysis-run141.zip`, распакован в `/tmp/fw141`. `ndtp-targeted-cfg.md` подтвердил на call-site `0x0804E2F0`: R4=`0x20014EB8`, R0=`0x20014EB8`; predecessor chain содержит `MOV R4,R1` в `0x0804D19E` и не содержит последующей записи R4. `ndtp-msg-object-trace.md` подтверждает MSG address `0x20015496`.
- **HEX не изменялся.** Это исправление статической object provenance; NDTP MSG не исправлен и runtime-тест не выполнен.


### Поиск записей в исправленный NDTP MSG field (2026-12-15)

- [x] Создан `firmware-analysis/trace_ndtp_msg_writers.py` (commit `c8bb05f4ac1dfa7405ae078938b95273cc8d9806`): сканирует materialization `0x20014EB8`/`0x20015496`, MOV-копии, ADD/SUB offsets и локальные store effective addresses; останавливается на ветвях, чтобы не переносить значения через basic blocks.
- [x] Workflow дополнен шагом `Trace NDTP MSG writers and computed field addresses` и artifact `ndtp-msg-writers.md` (commit `708d7d19089680a61d8f9a7e56b68751bc602a44`).
- [x] Run №143 / ID `49581674776` (script-only commit `c8bb05f4...`) и run №144 / ID `49581700325` (workflow commit `708d7d19...`) завершились `success`; job №144 `152674581858`, все 22 шага успешны. Artifact `16901410853` скачан в `/mnt/data/gd32f450-analysis-run144.zip`, распакован в `/tmp/fw144`.
- [x] `ndtp-msg-writers.md`: 129,716 Thumb instructions; 51 MOVW/MOVT materialization pairs OBJECT/FIELD; прямые +0x5DE operand sites — только `0x08034032: LDRB [R5,#0x5DE]` и `0x0803F04C: STRB [R8,#0x5DE]`; computed store candidates overlapping `0x20015496` — 0; literal loads OBJECT/FIELD — 0. Известный writer `0x0803F04C` относится к другому объекту `0x2001DF58`, адрес `0x2001E536`.
- [x] `trace_ndtp_object_callers.py` перенастроен с ошибочной базы `0x2001F128` на подтверждённую `0x20014EB8`; commit `8b3fae6bd6535aac1acd15c12c10fe3790ea4dda`.
- [x] Run №145 / ID `49582181015`, job `152676322816`, conclusion `success`, artifact `16901610758`. Отчёт получен, но **его call candidates недействительны**: при retargeting заменили ожидаемое значение объекта на `0x20014EB8`, но scanner всё ещё искал `MOVW #0xF128` (низшая половина прежней базы `0x2001F128`) и затем ошибочно маркировал эти регистры как `0x20014EB8`. Например, `0x0803EA8E: MOVW R5,#0xF128` — это прежняя база, не `0x20014EB8`. Не использовать список run145 для анализа caller-ов.

- [x] Caller scanner дополнительно ограничен: commit `f6e31b887c6fde1c1b23b88989511b7cf47d915c` — следует только fall-through после conditional branches и останавливается на unconditional jumps/returns, чтобы не переносить состояние регистра через чужие basic blocks. Этот run всё ещё использовал ошибочный low-halfword matcher и его pointer candidates невалидны.
- [x] Исправлен сам matcher: теперь ищет `MOVW #0x4EB8` + `MOVT #0x2001`, а не `#0xF128`; commit `c2f0b7921e4b0bab3b5e36f2a8892608ec836e12`.
- [x] Run №146 / ID `49582501809` (commit `f6e31b88...`) завершился `success`, но содержал тот же неверный low-halfword matcher; его pointer candidates не использовать.
- [x] Run №147 / ID `49582593984`, commit `c2f0b7921e4b0bab3b5e36f2a8892608ec836e12`, job `152677807924` завершился `success`; artifact `16900536608` скачан в `/mnt/data/gd32f450-analysis-run147.zip`, распакован в `/tmp/fw147`.
- [x] Корректный scan нашёл 7 direct BL candidates: `0x0802C5B6→0x0802C56A` (base в R1); `0x08033FB2→0x08033F70` (R1); `0x0803599A→0x08033F70` и `0x080359F4→0x08033F70` (R2); `0x080418A6→0x0804F454` (R0); `0x080496AC→0x0804664A` (R1); `0x08050F60→0x08051CD0` (R0). Это candidates из local fall-through scan, ещё не полный CFG proof.
- [x] `0x08033F70` декодирован как `MOVS R1,#0; STRH R1,[R0]; BX LR`; callsites `0x08033FB2/0x0803599A/0x080359F4` передают в R0 не MSG field, а другие адреса (в частности base+0x1B8/индексируемые элементы). Этот callee не является writer-ом `0x20015496`.
- [x] `ndtp-candidate-callees.md` классифицировал все 5 callees. `0x0802C56A` — `STRH 0,[R0]`; его R0 в callsite — base+0x1B8/другой slot, не MSG. `0x08033F70` — тот же нулевой halfword setter по R0=base+0x1B8/индексированному адресу. `0x0804F454` записывает -1 только в `[R0+0x604]`, `[R0+0x62C]`, `[R0+0x654]`; MSG offset +0x5DE не затрагивает. `0x0804664A` использует входной R0, а pointer base в candidate call был только в R1, поэтому его нельзя считать потребителем base. `0x08051CD0` не использует incoming R0 как object pointer; работает со stack-local и вызывает `0x0802BD44`. Прямого writer/copy в `0x20015496` среди этих callees не найдено.

- **HEX не изменялся.** Новые изменения только в Python static-analysis scripts и GitHub Actions workflow.

### Расширение caller/tail-call анализа и проверка callees (2026-12-15)

- [x] Runs №148 / ID `49582834612`, №149 / ID `49582882262`, №150 / ID `49582930330` завершились failure на шаге 17 из-за синтаксических ошибок в добавленном tail-branch отчёте (`found = set()\\ntail_found = set()` и literal `\\n` в списке строк). Это ошибки Python-скрипта; прошивка не затрагивалась.
- [x] Run №151 / ID `49582967623`, commit `e1ba2e00c25571fa28a5428472f02f3452678f6c`, job `152679178113` success, artifact `16901371854`. В отчёте 7 direct BL candidates и 6 unconditional branch candidates. Ветка `BX LR` и обычные внутренние B-ветви попали в список, поэтому их нельзя считать tail-calls.
- [x] Исправлен критерий tail-call: direct unconditional branch считается tail-call candidate только если target начинается с PUSH/STMDB prologue. Commit `be04e248e8372b7ff467d510af15befcbb8a3c29`.
- [x] Добавлен `trace_ndtp_candidate_callees.py` для inspection callees `0x0802C56A`, `0x08033F70`, `0x0804F454`, `0x0804664A`, `0x08051CD0` (commit `1b488b4d6e10529dc62a3c716fd74a525bc786be`); workflow step и artifact include добавлены commit `249f77526f0837e772a1b744c4a7a1e0a4b29164`.
- [x] Run №152 / ID `49583453381`, commit `be04e248...`, job `152680890498` success; artifact `16900562295`. В `ndtp-object-callers.md` остался один tail-call candidate с target prologue: `0x0802DA5E→0x0804CBB0`; он согласуется с доказанной передачей R1=`0x20014EB8`.
- [x] Run №154 / ID `49583595074`, commit `249f77526f0837e772a1b744c4a7a1e0a4b29164`, job `152681376971` success, 26 шагов; artifact `16902441296` скачан в `/mnt/data/gd32f450-analysis-run154.zip`, распакован в `/tmp/fw154`. (Run №153 был script-only commit; анализ нового шага выполнен в №154.)

- [x] Найден косвенный callback path в NDTP task handler `0x08043710`: `0x0804371C LDR R0,[R0,#0x60]` получает slot pointer из object; `0x08043734 LDR R1,[R0,#8]` читает callback; если он nonzero, `0x08043738 MOV R0,R4` передаёт object base и `0x0804373A BLX R1` вызывает callback. Этот путь не покрывается direct BL caller scan и может быть точкой обновления MSG.
- [x] Slot layout восстановлен: caller `0x0804E2C2..0x0804E2D0` вычисляет slot pointer как `base + 12*index` и сохраняет его в `[base+0x60]`; callback читается из `[slot+8]`. Для индексов 0..2 возможные callback slots — `0x20014EC0`, `0x20014ECC`, `0x20014ED8`. Дальнейший поиск writers/targets продолжен ниже через setup-callees `0x0804AFC0` и `0x0804AF90`.

- [x] Выявлены ещё два setup-callee, которые не попали в direct caller scan из-за того, что base удерживается в callee-saved R5: в `0x0804CBB0` после `MOV R5,R1` выполняется `MOV R0,R5; BL 0x0804AFC0`; в state block `0x0804CCA0` — `MOV R0,R5; BL 0x0804AF90`. Оба потенциально участвуют в регистрации/инициализации slot callback.
- [x] `trace_ndtp_candidate_callees.py` расширен на `0x0804AFC0` и `0x0804AF90`; commit `51a03dcf84963311850126e04abaffa210ad20b0`.
- [x] Run №155 завершён и setup-callees изучены; дальнейшая задача по callback slot writers перенесена в секцию «Анализ setup-callees и поиск callback slot writers» ниже.
- **HEX не изменялся.**

### Анализ setup-callees и поиск callback slot writers (2026-12-15)

- [x] Run №155 / ID `49584673766`, commit `51a03dcf84963311850126e04abaffa210ad20b0`, job `152685281188` success (26 steps); artifact `16901748876` скачан в `/mnt/data/gd32f450-analysis-run155.zip`, распакован в `/tmp/fw155`.
- [x] `0x0804AFC0` принимает base в R0 (caller `0x0804CBC4`) и работает с полями object `+0x130`, `+0x6B0`, `+0x6A8`, `+0x5C0`, `+0x174`, `+0x1A8`, `+0x1AC`; callback slots `+8/+0x14/+0x20` и MSG `+0x5DE` в линейном теле не пишет. Есть отдельные indirect callbacks через `[0x200140B0+0x5B8]`, `[object+0x5C0]` и таблицу `0x0805D9EC`; они не совпадают с task slot callback `[slot+8]` без дальнейшего CFG.
- [x] `0x0804AF90` принимает base в R0 (caller `0x0804CCA0`), вызывает `0x08020F0A` и `0x08020F4E`, затем пишет только byte `[object+0x65]=0x3D`; callback slot и MSG не затрагивает.
- [x] Добавлен `trace_ndtp_slot_callback.py` (commit `c2330307d836a3647de466e67e4185afb2e94fde`): ищет direct stores и локальные computed stores в callback slot addresses `0x20014EC0`, `0x20014ECC`, `0x20014ED8`, а также access к `[object+0x60]`/`[object+0x64]`.
- [x] Workflow добавлен шаг `Trace NDTP slot callback registration` и artifact `ndtp-slot-callback-trace.md` (commit `6d20a388b0125d7d696fb78fbabe6118abcca30a`).
- [x] Run после workflow commit `6d20a388...` завершён; результаты callback slot scan записаны в следующем подразделе.
- **HEX не изменялся.**

### Результат поиска slot callback writers (2026-12-15)

- [x] Run №157 / ID `49585537941`, commit `6d20a388b0125d7d696fb78fbabe6118abcca30a`, job `152688369746` success, 27 steps; artifact `16902671303` скачан в `/mnt/data/gd32f450-analysis-run157.zip`, распакован в `/tmp/fw157`.
- [x] `ndtp-slot-callback-trace.md`: direct callback slot materializations — 0; local computed callback-slot store candidates — 0; tracked accesses к object+0x60/+0x64 — 4: read +0x64 и +0x60 в `0x08043718/0x0804371C`, write +0x60 в `0x0804E2D0`, read +0x60 в `0x0804E2E6`. Следовательно, локальные base-materialization traces не обнаружили, кто записывает `[slot+8]`.
- [x] Это не доказывает отсутствия callback writer: сканер пока не переносит memory value `[object+0x60]` между store/load и не регистрирует вызовы, в которые передаётся computed slot pointer. Callback target остаётся неизвестным.
- [x] Slot scanner расширен: memory-state для `STR Rslot,[object+0x60]` → `LDR Rslot,[object+0x60]` и сбор BL/BLX, где R0-R3 содержат symbolic slot/callback expressions. Исполнение и вывод проверяются в run №160.
- **HEX не изменялся.**

- [x] Slot scanner upgraded to track local memory state across `[object+0x60]` store/load and to record calls where R0-R3 carry symbolic `object+12*index` slot pointers or callback values; added a seed for the proven handler callback path. Commit `17809f862b8fbf5a65d18bc8a70bc147be7b02b8`.
- [x] Run №158 / ID `49586427806`, commit `17809f862b8fbf5a65d18bc8a70bc147be7b02b8`, job `152689433902` success, artifact `16901733568`. Отчёт не показал callback load/call, потому что seed `0x08043710` был описан в MEMORY_SEEDS, но отсутствовал в SEEDS — сканер не запускал handler context. Это дефект тестового покрытия, не отрицательный результат.

- [x] Добавлен seed handler `0x08043710` с R0=`0x20014EB8`, чтобы переносить известный slot pointer из memory seed `[object+0x60]` и обнаружить LDR `[slot+8]`/BLX. Commit `af075426f6322f4ad799ce2de5167f1dacb94785`.
- [ ] Проверить новый run после commit `af075426...`; проверить callback load/call и выяснить, можно ли установить target или остаётся indirect.

### Выявлена причина начального нуля и дополнительные callback fields (2026-12-15)

- [x] Run №159 / ID `49586708858`, commit `4ee418f1998dcefa4da7ce314b95b49700d7de70`, job `152692557264` success; artifact `16901489130` скачан в `/mnt/data/gd32f450-analysis-run159.zip`, распакован в `/tmp/fw159`.
- [x] `0x08020F0A` — реализация zero-fill/memset: записывает нули в диапазон R0 длиной R1. `0x08020F4E` — второй zero-fill, использует block stores.
- [x] `0x0804AF90` при R0=`0x20014EB8` вызывает `0x08020F0A` с длиной `0x679`. Это обнуляет весь диапазон `0x20014EB8..0x20015530`, включая MSG byte `0x20015496` (offset +0x5DE), task callback slots `+8/+0x14/+0x20` и object callback field `+0x5C0` (`0x20015478`). После memset функция записывает только `[object+0x65]=0x3D`.
- [x] Та же `0x0804AF90` вызывает `0x08020F4E` с R0=`0x200140B0`, длина `0x5C4`; это обнуляет глобальный callback field `0x200140B0+0x5B8=0x20014668`.
- [x] `0x0804AFC0` позже проверяет и вызывает callback `[object+0x5C0]` (`BLX R1` в `0x0804B08C`) и global callback `[0x200140B0+0x5B8]` (`BLX R3` в `0x0804B02E`), оба поля находятся внутри областей, обнулённых setup. Эти callback pointers могут быть зарегистрированы позднее и являются новыми кандидатами на путь заполнения MSG.
- [ ] Найти все writers для callback pointer fields `0x20015478` и `0x20014668`, а также исследовать `0x080337A2`/`0x080337DE`, вызываемые из state-machine setup. Установить реальные callback targets и проверить, записывают ли они `0x20015496`.
- **Интерпретация:** подтверждено, что MSG поле становится нулевым при reset/init. Это ещё не полная runtime-причина пустого MSG: нужно найти ожидаемый последующий writer/callback и установить, почему он не срабатывает или не пишет поле.
- **HEX не изменялся.**

- [x] Run №160 / ID `49586838483`, commit `af075426f6322f4ad799ce2de5167f1dacb94785`, job `152693008432` success; artifact `16903740322` скачан в `/mnt/data/gd32f450-analysis-run160.zip`. Отчёт подтвердил load callback pointer `0x08043734: LDR R1,[R0,#8]`, но не зарегистрировал `BLX R1`, потому что symbolic tracker ошибочно очищал R1 на `CBZ R1` (branch operand трактовался как destination).
- [x] Исправлено: compare/branch/store/BLX инструкции теперь не очищают operand0; commit `0c3e8995727ff01130dd1fc3c76da4518f4ef992`.
- [ ] Проверить run после commit `0c3e899...`: подтвердить `0x0804373A BLX R1` в отчёте с R0=object, R1=callback loaded from slot+8; далее искать writers для `[object+0x5C0]` и global `[0x200140B0+0x5B8]`.

### Подтверждён indirect task-slot callback и новые callback fields (2026-12-15)

- [x] Run №161 / ID `49587678805`, commit `0c3e8995727ff01130dd1fc3c76da4518f4ef992`, job `152696028912` success; artifact `16904700558` скачан в `/mnt/data/gd32f450-analysis-run161.zip`. `ndtp-slot-callback-trace.md` теперь показывает `0x08043734: LDR R1,[R0,#8]` и `0x0804373A: BLX R1`, аргументы R0-R3: R0=`0x20014EB8`, R1=callback loaded from slot+8. Target callback остаётся runtime pointer из RAM.
- [x] Создан `trace_ndtp_object_callbacks.py` для поиска writers/call targets object callback `0x20014EB8+0x5C0=0x20015478` и global callback `0x200140B0+0x5B8=0x20014668`; commits `50882f33b787c5b671b9dc09cb549460dcd5cbb7` и `d91e311ef7e94dd5fc39de6d853833b14d422725` (fix MOVW/MOVT and callback-load tracking).
- [x] `trace_ndtp_candidate_callees.py` расширен на state setup helpers `0x080337A2` и `0x080337DE` (commit `acb5ca8e68f7a387f2e3d966118eb1c5648af295`).
- [x] Workflow включает шаг `Trace NDTP object and global callback fields` и artifact `ndtp-object-callbacks.md` (commit `8d231ee81697fe57ccdf514b6fe1f3ef10500c65`).
- [ ] Проверить runs №162 / ID `49587908208`, №163 / ID `49588002319`, №164 / ID `49588034392`, №165 / ID `49588063453`; нужен последний успешный run на workflow commit №165, скачать artifact, проверить stores в `0x20015478`/`0x20014668`, callback targets и тела `0x080337A2`/`0x080337DE`. Если targets установлены, проверить, пишут ли они `0x20015496`.
- **HEX не изменялся.**

### Callback field writers обнаружены (2026-12-15)

- [x] Run №165 / ID `49588063453`, workflow commit `8d231ee81697fe57ccdf514b6fe1f3ef10500c65`, job `152697408890` success, 28 steps; artifact `16904361226` скачан в `/mnt/data/gd32f450-analysis-run165.zip`, распакован в `/tmp/fw165`.
- [x] `ndtp-object-callbacks.md` нашёл 4 записи в global callback field `0x20014668`: `0x0804217E` устанавливает Thumb target `0x08048D08`; `0x08049CC4` — `0x08048D1E`; `0x0804B5E2` — `0x0802E6E0`; `0x0804B642` — `0x0802E6EC`. Это реальные runtime callback registrations, а не только чтения.
- [x] В object callback field `0x20015478` прямой writer пока не найден; load и indirect call подтверждены: `0x0804B084 LDR R1,[R4,#0x5C0]`, `0x0804B08C BLX R1` с R0=`0x20014EB8`. Для global callback подтверждены load `0x0804B026 LDR R3,[R7,#0x5B8]` и call `0x0804B02E BLX R3`.
- [x] `trace_ndtp_candidate_callees.py` расширен на зарегистрированные callback targets `0x08048D08`, `0x08048D1E`, `0x0802E6E0`, `0x0802E6EC`; исправлен останов на conditional `POPNE` (commit `519d750909229e9a5b92048dfb1573d2d45395a4`).
- [x] Run №166 / ID `49588729360`, commit `519d750909229e9a5b92048dfb1573d2d45395a4`, job `152699783544` success, 28 steps; artifact `16903352599` скачан в `/mnt/data/gd32f450-analysis-run166.zip`, распакован в `/tmp/fw166`.

- [x] Callback target bodies: `0x08048D08` читает `[0x200140B0+0x5B6]` и вызывает `0x0802D160`; `0x08048D1E` корректирует halfword `0x20014E4E` с 0xF на 0x10; `0x0802E6E0` ставит byte `[R1+0x6D0]=1`; `0x0802E6EC` обнуляет `[R1+R2]`, при флаге `0x20015CA8` вызывает `0x08040DE8` с flash string, затем ставит `[R4+0x6D0]=1`. Ни один из четырёх callback targets напрямую не пишет NDTP MSG `0x20015496`.
- [x] `0x080337A2` — gate по byte `0x20015594`; при выполнении условий очищает этот flag и tail-branches в `0x080550C4`. `0x080337DE` вызывает три startup hooks из global table `0x20000308` и записывает два function pointers в `0x20000328`; прямого MSG writer в линейном теле нет.
- [x] Для дальнейшего разбора добавлены helper targets `0x0802D160` и `0x08040DE8` в callee report; commit `ef3d9337b662fad5745f4c86b7ba49ebb7ca5bbb`.
- [ ] Следующий шаг: проверить helper bodies `0x0802D160`/`0x08040DE8`, затем восстановить caller contexts/условия регистрации для четырёх stores в global callback field и проследить, какой callback активен при NDTP builder call. Параллельно искать, кто заполняет `0x20015496` после memset.
- **HEX не изменялся.**


### Результаты callback-проверки и следующий trace (2026-12-15)

- [x] Проверен Actions run №165 / ID `49588063453`, commit `8d231ee81697fe57ccdf514b6fe1f3ef10500c65`: conclusion `success`; artifact ID `16904361226`, SHA-256 `f544e50f77b46f3758bfb95a215f109f669876d55a1b653d0ce9ce8361cf3855`. Artifact скачан как `/mnt/data/gd32f450-analysis-run165.zip`, распакован в `/tmp/fw165`.
- [x] `ndtp-object-callbacks.md`: локальные candidate stores в object callback field +0x5C0 не найдены; global callback field +0x5B8 имеет stores в `0x0804217E`, `0x08049CC4`, `0x0804B5E2`, `0x0804B642`. Loads/calls: `0x0804B02E BLX R3` для global callback и `0x0804B08C BLX R1` для object callback.
- [x] В `ndtp-candidate-callees.md` обнаружен важный ранее не выделенный store: `0x0804E7E0 LDR R0,[R5,#8]`; `0x0804E7E4 STR R0,[R4,#0x5C0]`. Это кандидат регистрации object callback, но значение R4 и адрес R5 в этом месте ещё не доказаны; поэтому нельзя утверждать, что запись идёт в `0x20015478`.
- [x] Там же `0x0804B168 STR.W R0,[R4,#0x5C0]` при R0=0 — очистка callback field, не установка.
- [x] `0x080337A2` вызывается из `0x0804CBC8`, читает byte `0x20015594` и возвращается, если он не равен 1; в просмотренном линейном теле нет записи callback/MSG.
- [x] `0x080337DE` вызывает три indirect callbacks из таблицы по адресу `0x20000308` и записывает два указателя в `[0x20000328]`/структуру; это не доказывает связь с NDTP MSG.
- [x] Создан `firmware-analysis/trace_ndtp_callback_registration.py` (commit `1acf2717eeda13a7563b2b9f298647d994921aa7`) для выделенного отчёта по function region `0x0804E668..0x0804E7E4`, прямым ссылкам и всем decoded access с displacement +0x5C0.
- [x] Workflow включает новый шаг `Trace NDTP callback registration candidate` и artifact `ndtp-callback-registration.md` (commit `92455d1ff35f21f73112b5ed84f15f9e1a638593`).
- [x] Actions run №168 / ID `49588995894`, commit `92455d1ff35f21f73112b5ed84f15f9e1a638593`, job `152700785031` завершился `success`; все 26 шагов успешны. Artifact ID `16904171373`, SHA-256 `df9b7feb2a217ffe2815a98021d14c0dbbc6975e3b0ed650ae30530c5f76f435`, скачан в `/mnt/data/gd32f450-analysis-run168.zip`, распакован в `/tmp/fw168`.
- [ ] Если R4 подтвердится как `0x20014EB8`, проследить callback target до тела функции и проверить, записывает ли он MSG byte `0x20015496`; если нет — продолжить поиск generic setter/indirect write/copy.
- **HEX не изменялся.** Run №165 artifact содержал отдельный `FIXED.hex`, но он не менялся в этом цикле и не является исправлением NDTP MSG.


### Уточнение callback-registration CFG после run №168 (2026-12-15)

- [x] `ndtp-callback-registration.md` подтвердил код в районе callback store, но опроверг прежнюю привязку function entry к `0x0804E668`: адрес `0x0804E668` попадает в область данных/таблицы, а настоящий видимый PUSH-пролог начинается с `0x0804E714`.
- [x] В начале `0x0804E714`: `MOV R6,R3`, `MOV R5,R2`, `MOV R4,R1`. Следовательно, store `0x0804E7E4: STR [R4,#0x5C0],R0` записывает callback в объект, переданный входным аргументом R1; источник callback — `[R5+8]` после вычисления индексированного указателя R5. Это уточняет dataflow, но не доказывает, что R1 = `0x20014EB8`.
- [x] `0x0804E720` читает глобальный dispatch pointer `0x200160D0`; если он ненулевой, `0x0804E734 MOV PC,R0` выполняет косвенный переход. Нужны writers этого глобального указателя и фактическая таблица/target. Прямых immediate refs к entry `0x0804E714` текущий отчёт не обнаружил; прямой branch к `0x0804E668` из `0x0804E7F8` не следует трактовать как функцию из-за data/literal region.
- [x] Скрипт `trace_ndtp_callback_registration.py` исправлен: entry перенесён на `0x0804E714`, добавлены поиск literal/aligned refs и локальные обращения к global dispatch pointer `0x200160D0`. Commit `125e8c549e4629acf66a95ac54b85fa72ba99555`.
- [x] Actions run №170 / ID `49589661008`, commit `125e8c549e4629acf66a95ac54b85fa72ba99555`, job `152703217704` завершился `success`, 29 шагов; artifact `16903887042` скачан в `/mnt/data/gd32f450-analysis-run170.zip`, отчёт прочитан.
- [x] Caller-и `0x0804E714` найдены; R1 доказан как NDTP base `0x20014EB8`, R2 — три descriptor tables `0x0805E1C0`, `0x0805E260`, `0x0805E3B4`. Осталось декодировать записи `[R5+8]` и определить callback targets.
- **HEX не изменялся.** Run №168 лишь статически подтвердил функцию-кандидат; ни callback target, ни runtime заполнение MSG пока не установлены.

### Caller proof for callback registration and table decoding (2026-12-15)

- [x] Run №170 / ID `49589661008`, commit `125e8c549e4629acf66a95ac54b85fa72ba99555`, job `152703217704` success, 29 steps; artifact `16903887042` downloaded to `/mnt/data/gd32f450-analysis-run170.zip`, extracted `/tmp/fw170`.
- [x] `ndtp-callback-registration.md` found three direct callers of `0x0804E714`: `0x0804CD48`, `0x0804CE02`, `0x0804CE78`. Their arguments: R1=`R5` (parent context object), R2=`0x0805E1C0`/`0x0805E260`/`0x0805E3B4`, R3=`8`/`10`/`4` respectively.
- [x] Parent `0x0804CBB0` receives R1=`0x20014EB8` from the tail-call at `0x0802DA5E`, copies it to R5; therefore each call to `0x0804E714` passes R1=`0x20014EB8`, and the callee's `MOV R4,R1` proves `0x0804E7E4` writes callback into the actual NDTP object's field `0x20015478`.
- [x] The callback descriptor tables are 20-byte records: code indexes with `index*5`, loads `[record+8]`, and stores that pointer to object+0x5C0. Caller R3 counts are 8, 10 and 4 entries. A decoder was added as `trace_ndtp_callback_tables.py` (commit `56f4df3524d5184b05fe5ddbad6144afee2f976e`) and workflow step/artifact `ndtp-callback-tables.md` (commit `8374975beff64ff3a2fdf31b01856a856e33b12d`).
- [x] Run №171 / ID `49590806198`, commit `56f4df3524d5184b05fe5ddbad6144afee2f976e`, job `152707372098` success, artifact `16904172783`; run №172 / ID `49590834875`, workflow commit `8374975beff64ff3a2fdf31b01856a856e33b12d`, job `152707468680` success, artifact `16903538048`.

- [x] `ndtp-callback-tables.md` decoded all 22 records. Nonzero callback field +0x08 values: table `0x0805E1C0` index 1 → `0x0804AC34`, index 5 → `0x0804AF54`, index 6 → `0x0804AEFC`; table `0x0805E260` index 0 → `0x0804AF72`; table `0x0805E3B4` has no nonzero +0x08 callbacks. All other +0x08 values are zero.
- [x] `trace_ndtp_candidate_callees.py` expanded to inspect these four table-selected callbacks; commit `7b25719ff43620850d123f0cd51cf09aeedb2784`.
- [x] Run №173 / ID `49591152153`, commit `7b25719ff43620850d123f0cd51cf09aeedb2784`, job `152708606165` success, artifact `16903409948` downloaded to `/mnt/data/gd32f450-analysis-run173.zip`, extracted `/tmp/fw173`.

- [x] Callback bodies from table +0x08: `0x0804AC34` sets `[object+0x6B4]` and `[object+0x6B8]` from a config table; `0x0804AEFC` compares strings at object+0x66 and calls `0x08020630` to write a 0x1E-byte field at object+0x679; `0x0804AF54` calls `0x08020630` for a 0x10-byte field at object+0x697; `0x0804AF72` calls `0x08020630` for a 0x14-byte field at object+0x5CA. None directly accesses MSG +0x5DE in its body.
- [x] Notable adjacency: `0x0804AF72` writes 0x14 bytes starting at object+0x5CA, whose end is immediately before MSG offset +0x5DE. Need inspect `0x08020630` semantics (possible terminator/length side effect) before ruling out indirect/adjacent write.
- [x] `trace_ndtp_candidate_callees.py` expanded to inspect helpers `0x08020630`, `0x08020CE2`, `0x08020FF8`; commit `bbb70524997c643ac268fe990e36097952c1efb3`.
- [x] Run after commit `bbb70524...` завершён; helper `0x08020630` не выходит за пределы destination buffer, подробный результат записан в следующем подразделе.
- **HEX не изменялся.**

### Проверка форматирующего helper и дальнейшие state callbacks (2026-12-15)

- [x] Run №174 / ID `49591703790`, commit `bbb70524997c643ac268fe990e36097952c1efb3`, job `152710583686` success, 30 steps; artifact `16905895451` downloaded to `/mnt/data/gd32f450-analysis-run174.zip`, extracted `/tmp/fw174`.
- [x] `0x08020630` — bounded string-format helper: computes destination end as `dest + length - 1` before formatting; for callback `0x0804AF72`, dest=`object+0x5CA`, length=`0x14`, so last byte is `object+0x5DD`. It does not write past the 20-byte buffer into MSG byte `object+0x5DE`. Adjacent-buffer hypothesis ruled out for this helper.
- [x] Table interpretation extended: `+0x0C` and `+0x10` columns are the main state callbacks invoked by `0x0804E714` depending on object state `+0x65`; these are distinct from the optional `+0x08` callback installed into `object+0x5C0`.
- [x] Added main state callback targets `0x08041678`, `0x08044FBA`, `0x08044FAA`, and helper `0x0804E800` to callee trace; commit `4b264522843b18d2202c36ed8f951b4d330a0bfc`.
- [ ] Проверить run №175 после commit `4b264522...`; приоритетно проверить, записывают ли state callbacks `0x08041678`, `0x08044FBA`, `0x08044FAA` byte `[object+0x5DE]` или вызывают setter/copy, и проследить, какая ветка `object+0x65` активна перед builder.


### Результаты callback setter caller run №194 (2026-12-15)

- [x] Run №194 / ID `49609587939` завершился `success`; job ID `152774897325`, все 27 основных шагов успешны. Анализируемый commit: `0b6e2828e6dc02eeccb9e44e84603a71f1a1c36d`.
- [x] Artifact `gd32f450-analysis-report`, ID `16913926988`, SHA-256 `fa4d627fc0b65f47b363c86a424c424057a1dae82f640ecda7d2026d7ad2d4a1`, скачан и распакован в `/tmp/fw194`. Изучены `ndtp-callback-registration.md`, `ndtp-callback-tables.md`, `ndtp-msg-object-trace.md`, `ndtp-msg-writers.md`, `ndtp-object-callbacks.md`, `ndtp-slot-callback-trace.md`.
- [x] Восстановлены аргументы всех трёх прямых callers `0x0804E714`: `0x0804CD48` передаёт R1=R5 (NDTP object), R2=`0x0805E1C0`, R3=8; `0x0804CE02` — R1=R5, R2=`0x0805E260`, R3=10; `0x0804CE78` — R1=R5, R2=`0x0805E3B4`, R3=4. R3 — число записей, stride таблицы — 0x14, callback загружается из entry+8.
- [x] Связь R5 с объектом доказана по CFG/caller provenance: `0x0802DA5E` передаёт R1=`0x20014EB8` в `0x0804CBB0`; пролог `0x0804CBB0` сохраняет R1 в R5; R5 далее не перезаписывается до этих callsites. Следовательно, setter `0x0804E7E4` действительно может записать callback в `0x20014EB8+0x5C0 = 0x20015478`.
- [x] Декодированы все ненулевые callback candidates таблиц: `0x0804AC34`, `0x0804AF54`, `0x0804AEFC`, `0x0804AF72`. Их исследованные тела не содержат прямой записи в NDTP MSG `0x20015496`. В частности, `0x0804AF72` форматирует строку в буфер object+0x5CA длиной 0x14: диапазон буфера заканчивается на object+0x5DD, непосредственно перед MSG object+0x5DE. Helper `0x08020630` вычисляет end=buffer+size-1 и использует bounded output helper; по статическому коду этот callback не должен пересекать MSG byte.
- [x] `ndtp-msg-object-trace.md` подтверждает различие объектов: event-handler store `0x0803F04C` пишет в `0x2001DF58+0x5DE = 0x2001E536`, тогда как NDTP builder читает `0x20014EB8+0x5DE = 0x20015496`. Это разные RAM objects; event-handler store не объясняет заполнение NDTP MSG.
- [x] По `ndtp-msg-writers.md` текущий статический scan видит только builder read `0x08034032` и event-handler write `0x0803F04C` с displacement +0x5DE; computed stores из локальных OBJECT/FIELD traces не найдены. Это не исключает interprocedural memcpy/descriptor/DMA/indirect aliases.
- [x] Глобальный dispatch pointer `0x200160D0` читается в `0x0804E720`; при ненулевом значении выполняется `MOV PC,R0`. Run №194 нашёл один store через локально материализованный R8 (`0x0804E740`), но линейная эвристика обрывается на indirect branch и не является исчерпывающим списком writers. Не трактовать этот единственный результат как полный global XREF.
- [x] Исходный HEX не изменён; artifact содержит отдельный ранее существовавший FIXED HEX. Это статический анализ, не runtime-проверка платы.
- [ ] Следующий шаг: проследить все функции, получающие NDTP object/interior pointer, на generic copy/format/setter calls с вычислением фактического destination range; отдельно проверить object+0x5DE и bulk writes, включая вызовы из owner/state-machine path. Не объединять event-handler object `0x2001DF58` с NDTP object `0x20014EB8`. После этого проверить возможные writers через startup/descriptor initialization и только затем выбирать минимальный патч.


### Расширение object-field XREF scan после run №194 (2026-12-15)

- [x] В `firmware-analysis/trace_ndtp_msg_writers.py` расширен локальный materialization scan: теперь он отдельно собирает stores в NDTP object fields `+0x08/+0x14/+0x20/+0x60/+0x64/+0x5C0`, а не только stores, пересекающие MSG. Тот же список offsets применяется к seeded object-argument traces.
- [x] Commit: `87808186caae6a006dc0f9780ef9e01fce5740e7` (`Expand NDTP object field write provenance scan`).
- [x] После задержки GitHub Actions создал run №195 / ID `49625716443` на commit `87808186caae6a006dc0f9780ef9e01fce5740e7`; job ID `152832817076`. На момент проверки `in_progress`, artifact ещё отсутствует. Скрипт исполняется; выводы по расширенному XREF делать только после чтения artifact.
- [ ] После запуска сравнить новые stores в `+0x08/+0x14/+0x20` (callback slots), `+0x60/+0x64` (slot cursor/state), `+0x5C0` (object callback) с предыдущими CFG findings. Затем проследить любые новые helper calls, которые получают object/interior pointers, и вычислить фактические write ranges относительно MSG `0x20015496`.


## Результаты расширенного NDTP object-field scan — run №195 (2026-12-15)

- GitHub Actions run #195 завершился успешно: https://github.com/maxidrom2008/test/actions/runs/49625716443
- Head commit: `87808186caae6a006dc0f9780ef9e01fce5740e7`; artifact ID `16920283934`, SHA256 `1fcb4ee0e3743f27f38d97f886ce115df006671594e401dc68db3d445e6445df`.
- Отчёт `ndtp-msg-writers.md` повторно подтвердил: прямые операнды +0x5DE — только чтение в `0x08034032` и запись в `0x0803F04C`; локальных computed stores, перекрывающих реальный MSG `0x20015496`, не найдено.
- Запись `0x0803F04C` относится к отдельному event-handler object `0x2001DF58`, её адрес назначения `0x2001E536`; это не NDTP MSG `0x20015496`.
- Новый глобальный local-trace поиск записей в отслеживаемые поля NDTP (+0x08/+0x14/+0x20/+0x60/+0x64/+0x5C0) также не нашёл записей в локальных traces.
- `ndtp-slot-callback-trace.md`: callback slots +0x08/+0x14/+0x20; локальные трассы не обнаружили записи callback pointers в slot+8. Поле object+0x60 записывается в `0x0804E2D0`, читается в `0x0804E2E6`; callback загружается из slot+8 в `0x08043734` и может вызываться в `0x0804373A`.
- `ndtp-object-callbacks.md`: подтверждены записи только в global callback field `0x20014668` из четырёх мест; object callback field `0x20015478` загружается/вызывается в `0x0804B084/0x0804B08C`, но локальная трасса не нашла его store.
- Вывод: run195 расширил отрицательные результаты, но не установил источник MSG. Это всё ещё статический локальный анализ; generic memcpy/memset, descriptor copy, DMA и aliases не исключены. Следующий шаг — анализ функций/путей, передающих NDTP object или interior pointers (в частности `0x0802C56A`, `0x08033F70`, `0x0804F454`, `0x0804664A`, `0x08051CD0`) и generic memory-copy/set helpers; затем отдельно проверить descriptor/transport path.
- Firmware HEX не изменялся.


## Уточнение по object-argument callees после run №195

- Проверены тела нескольких кандидатов из `ndtp-object-callers.md`:
  - `0x0802C56A`: только `movs r1,#0; strh r1,[r0]; bx lr`; вызывается с destination object+0x1B8, обнуляет только halfword по этому адресу.
  - `0x08033F70`: аналогично обнуляет halfword по переданному object+0x1B8; MSG +0x5DE не затрагивает.
  - `0x0804F454`: при R0=NDTP object записывает -1 в +0x604, +0x62C, +0x654; диапазон не включает MSG +0x5DE.
  - `0x08051CD0`: тело использует локальный стек и helper `0x0802BD44`, переданный R0 не используется в декодированном теле.
  - `0x0804664A`: callsite `0x080496AC` не передаёт NDTP object в R0 (объект находится в R1); тело работает с R0 и далее с ним, поэтому этот seeded call не является записью в NDTP object.
- `0x08020F0A` — byte/halfword/word zero-fill helper (memset-подобная функция). `0x0804AF90` вызывает его с R0=NDTP object и длиной `0x679`, что подтверждает полную очистку NDTP object при этом пути и начальное MSG=0.
- `0x0804AFC0` — не найденный writer MSG: на входе R5=указатель входного потока (R1), R4=другой owner/context (R0); поток читается через `0x08047238`, а локальные stores идут через R4. Его нельзя трактовать как direct NDTP object writer только потому, что один caller передаёт NDTP pointer в R1.
- Следующая цель анализа: проследить callback, вызываемый из `0x0804B08C` через object+0x5C0, включая все возможные callback targets и их memory effects; отдельно разобрать global dispatch pointer `0x200160D0` и его runtime state targets. Это наиболее вероятные оставшиеся непрямые пути, не исключённые локальным сканом MSG.


## Проверка callback targets из descriptor tables

- По `ndtp-callback-tables.md` возможные callbacks из word +0x08: `0x0804AC34`, `0x0804AEFC`, `0x0804AF54`, `0x0804AF72`. Активный target зависит от runtime index/state.
- Повторная проверка тел:
  - `0x0804AC34`: пишет только object+0x6B4 и object+0x6B8; вызывает `0x08020FF8`.
  - `0x0804AEFC`: форматирует 30 байт в destination object+0x679 из source object+0x66.
  - `0x0804AF54`: форматирует 16 байт в destination object+0x697 из source object+0x66.
  - `0x0804AF72`: форматирует 20 байт в destination object+0x5CA из source object+0x66. Максимальный последний байт — +0x5DD; MSG расположен на +0x5DE, то есть callback заканчивает запись ровно перед MSG.
- Следовательно, все четыре callback targets из трёх descriptor tables исключены как непосредственные writers MSG +0x5DE в изученных телах; в частности, прежнее подозрение на переполнение callback `0x0804AF72` не подтверждается.
- Следующий приоритет: runtime target/state provenance для глобального dispatch pointer `0x200160D0`, а также внешние transport/descriptor paths, которые могут передать MSG через косвенный destination pointer.


## Новый приоритет: NDTP task-slot callback payloads (2026-12-15)

- В `ndtp-slot-callback-trace.md` ранее были перечислены slot bases object+0x08/+0x14/+0x20, но сканер не проверял payload callback words по slot+0x08. Это пропуск: абсолютные offsets NDTP object — **+0x10/+0x1C/+0x28**.
- `0x0804E2C2..0x0804E2D0` вычисляет slot pointer как `object + 12*index` и сохраняет его в `[object+0x60]`; task handler `0x08043710` загружает callback из `[slot+8]` в `0x08043734` и вызывает его в `0x0804373A` с R0=NDTP object. Это подтвержденная структура вызова.
- В CFG функции `0x0804D190` обнаружены `strh r2,[r1,#8]` в `0x0804E4A2` и `0x0804E4CE`. Пока не установлено, является ли R1 одним из slot pointers или другим descriptor pointer; эти инструкции требуют регистрового/адресного разрешения.
- Это более конкретный непрямой путь, чем уже проверенные `object+0x5C0` callbacks. Расширен `trace_ndtp_callback_registration.py`: добавлены focused windows для `0x0804E2C2`, `0x0804E4A2`, `0x0804E4CE`, `0x08043710`, `0x08043734`, `0x0804373A`, а также scan stores к offsets +0x08/+0x10/+0x14/+0x1C/+0x20/+0x28/+0x5DE/+0x60/+0x64.
- Script commit: `40be3933a72ed2c7d728ab32da32bebae55d8075`. Actions run №196 / ID `49627579359` queued at commit; дождаться artifact и разобрать окна/CFG прежде чем делать вывод о payload writer.
- Следующий шаг после run №196: восстановить R1 в `0x0804E4A2/0x0804E4CE`, сопоставить destination с `0x20014EC0/0x20014ECC/0x20014ED8` и их `+8` callback words, затем проследить callback targets из этих words до memory effects по NDTP object+0x5DE.
- HEX не изменялся.


## Корректировка аргументов parser 0x0804AFC0

- Уточнена прежняя формулировка о `0x0804AFC0`: caller `0x0804CBB0` передаёт `R0=R5=0x20014EB8` и `R1=0x20000078`; пролог `0x0804AFC0` копирует R0 в R4 (NDTP object), R1 в R5 (input stream). Следовательно, это действительно функция, работающая с NDTP object, а не с отдельным owner object.
- Её stores по CFG: object+0x66 (входные данные), +0x130, +0x170, +0x174, +0x1AC, +0x6A8, +0x6B0; она вызывает object callback `[object+0x5C0]` в `0x0804B08C` при обработке CR/LF и очищает callback field в `0x0804B168` на ветке возврата 1.
- В просмотренном CFG нет store в object+0x5DE; direct +0x5DE store по-прежнему только отдельный event-handler object `0x2001DF58`. Прежнюю запись, будто R4 у `0x0804AFC0` — другой owner/context, считать исправленной.
- Следующий объектный callback путь `0x0804B08C` зависит от `object+0x5C0`; известные targets из descriptor tables (`0x0804AC34`, `0x0804AEFC`, `0x0804AF54`, `0x0804AF72`) не пишут MSG в проверенных телах. Отдельно остаётся task callback из `[slot+8]` в `0x08043734/0x0804373A`.


## Результаты task-slot payload trace — run №196 (2026-12-15)

- Actions run №196 / ID `49627579359`, commit `40be3933a72ed2c7d728ab32da32bebae55d8075`, job `152839520609` завершился `success`; artifact ID `16920383592`, SHA256 `65eaabce5c51038349a595f0ca8d3713926c3c3b0031f6b89012a523fe8b3eb3`.
- Новый CFG scan функции `0x08043710` обнаружил пять stores в callback payload `[slot+8]`: `0x080437A4`, `0x08043814`, `0x0804383C`, `0x08043860`, `0x080438E8`. Это важное отличие от предыдущего скана, который смотрел только на slot bases +0x08/+0x14/+0x20 и не отслеживал динамический slot pointer из object+0x60.
- Три callback values восстановлены точно: `0x08043814` записывает Thumb pointer `0x0803DF0F` (entry `0x0803DF0E`); `0x0804383C` записывает `0x08036589` (entry `0x08036588`); `0x08043860` записывает `0x0803DE8F` (entry `0x0803DE8E`). `0x080437A4` записывает ноль (сброс callback). Значение в `0x080438E8` пока не восстановлено.
- `0x08043734` загружает callback из `[slot+8]`, `0x0804373A` вызывает его через BLX с R0=NDTP object. Значит callbacks `0x0803DF0E`, `0x08036588`, `0x0803DE8E` — новые реальные кандидаты на indirect memory effects в NDTP object и должны быть проверены на запись object+0x5DE.
- Уточнено, что stores `0x0804E4A2` и `0x0804E4CE` не относятся к NDTP slot payload: обе инструкции используют R1=`0x2001F128`, пишут в глобальную state structure +8; не считать их stores в object+0x10/+0x1C/+0x28.
- В `trace_ndtp_callback_registration.py` добавлены focused windows для task callback setters и вывод switch table. Commit `95b09b20973c631b2fa9a6c6d6a60c0d9941b21d`.
- В `trace_ndtp_candidate_callees.py` добавлены targets `0x0803DF0E`, `0x08036588`, `0x0803DE8E` для body/memory-effects inspection. Commit `3bac018be781e83d813c7f1361813a548e5d0e4f` (текущий main head при фиксации).
- Actions run на commit `95b09b20973c631b2fa9a6c6d6a60c0d9941b21d` появился как run №197 / ID `49628354491` (queued на момент проверки); он не включает второй commit `3bac018...`, поэтому дождаться также run на текущем HEAD или повторно проверить run list.
- Следующий шаг: получить callback function bodies и определить, какие из трёх targets действительно вызывают `0x08034004`/transport или записывают object+0x5DE; отдельно разрешить `0x080438E8` и все TBB case targets. HEX не изменялся.


## Результаты callback body / state-dispatch trace — run №198 (2026-12-15)

- Actions run №198 / ID `49628362386` завершился `success`; анализируемый commit `3bac018be781e83d813c7f1361813a548e5d0e4f`; artifact `16920893553`, SHA256 `1f893c435885c010ddd13acbcc63a01f4b922f753c2d1a98423f8c12bcdbd726`.
- Установлен четвёртый task-slot callback target: store `0x080438E8` пишет Thumb pointer `0x0803DEC9` (entry `0x0803DEC8`). Итого реальные значения `[slot+8]`: `0x0803DF0E`, `0x08036588`, `0x0803DE8E`, `0x0803DEC8`; `0x080437A4` очищает поле нулём.
- Проверены тела всех четырёх callback targets: `0x0803DF0E` и `0x0803DE8E` проверяют slot state и инкрементируют counters object+0x5EC/+0x5F6/+0x5F8; `0x0803DEC8` делает аналогичное обновление counters после helper `0x0802485C`; `0x08036588` только проверяет slot state==7 и возвращает boolean. Ни один не пишет object+0x5DE.
- TBB branch из task handler (`0x0804386E/0x080438F6`) уходит в state/output routines; проверенный участок `0x0803554C..0x08035A30` формирует payload в object+0x1BA и обновляет длину object+0x1B8; операндов +0x5DE нет.
- Дополнительно разобраны helper candidates: `0x080332B0` получает NDTP object в R1 и использует его поля +0x5C8/+0x65/+0x6CF/+0x6D0/+0x6D4, обновляет глобальную state pointer; stores в +0x5DE нет. `0x0804B36C` — всего лишь `strb 0x3D,[object+0x65]`. `0x080510CC` форматирует из global table в stack buffer. `0x0804E41E` вызывает его с R0=SP. Эти helper paths не объясняют MSG.
- `0x08050D98` готовит bounded format destinations object+0x5CA (0x14 bytes) и object+0x697; это не пересекает +0x5DE. `0x080533A6` читает object+0x6B4; `0x08054236` меняет object+0x5BA; прямой записи в MSG нет.
- `0x0804AFC0` parser path проверен подробнее: R4=NDTP object, R5=input stream; входные байты записываются в object+0x66 с index/length в object+0x130, ограничение сравнивается с 0xC8 (200 bytes), terminator пишется в object+0x66. Максимальный input buffer заканчивается до +0x130, не приближается к +0x5DE. CR/LF вызывает callback `[object+0x5C0]`; он также не пишет MSG в известных targets.
- Расширен `trace_ndtp_candidate_callees.py` для анализа всех 22 literal-pool state targets из global dispatch pointer, четырёх task callbacks и оставшихся helpers. Commit `ad190d4339903fc89ceb3a2758c711e64bb5fa13`; Actions run №199 / ID `49629668378` queued на момент записи. Дождаться artifact и просмотреть все state-target bodies/call edges.
- Промежуточный вывод: основные callback/parser/task-state пути проверены и не являются writer MSG. Осталась проверка полного набора 22 dispatch states и generic copy/indirect destinations. HEX не изменялся.


## Расширение анализа descriptor payload и generic copy (2026-12-15)

- В NDTP builder `0x08034004` кроме MSG `object+0x5DE` читает `object+0x5E0`, `object+0x5E4` и counter `object+0x5EC`; task callbacks обновляют counters `+0x5EC/+0x5F6/+0x5F8`. Эти соседние поля могут раскрыть общий initializer/descriptor path для MSG, поэтому новый scan отслеживает offsets `+0x5DE/+0x5E0/+0x5E4/+0x5E8/+0x5EC/+0x5F6/+0x5F8` вместе с callback slots.
- `0x08020D78` декодирован как memcpy-like helper: R0=destination, R1=source, R2=length. `0x08020F0A` и `0x08020F4E` — zero-fill helpers (R0=destination, R1=length); `0x08020630` — bounded formatter (R0=destination, R1=capacity); `0x08020604` — форматирующий helper с неизвестной максимальной длиной. Предыдущий call-range detector ошибочно принимал R1 за length для всех вызовов; он исправлен на target-specific ABI и теперь отмечает все known write-helper calls с destination внутри NDTP object.
- `trace_ndtp_msg_writers.py` расширен: tracked offsets включают callback payload +0x10/+0x1C/+0x28 и message descriptor fields; seed trace добавлен для всех 22 global-dispatch state targets, четырёх task callbacks, четырёх object callbacks и helpers `0x080332B0/0x080432E4/0x0804A7AA`. Commit `3234e81d52af519b1448ab90a12adb0531c74842`.
- Исправлен helper-call range tracking по реальным ABI для memcpy/zero-fill/format functions. Commit `40e8f9bcac3c263563edab039a55f5ff0fd2751f`.
- В candidate callee report добавлены `0x08020D78` и `0x08020604`. Commit `6f1f72ac8db0128f0ce3b23ec9858b95163f76e6`.
- Actions runs №200/201 / IDs `49630126588`, `49630489442`, `49630512071` queued/in progress на момент записи; дождаться artifact на последнем HEAD `6f1f72a...` и проверить все calls с destination в NDTP object, особенно диапазоны, пересекающие `0x20015496`.
- Дополнительный локальный disassembly state block `0x0804D1F0..0x0804DAF0`: прямых stores к `object+0x5DE` нет; call с R0=object к `0x080432E4` только читает object+0x6B4 и выбирает строку для `0x0804E800`; call к `0x0804A7AA` только читает object+0x6B4 и возвращает таблицу. Остальные вызовы получают descriptor/string/value, а не NDTP object.
- HEX не изменялся.


## Результаты interprocedural object/copy scan — run №201 (2026-12-15)

- Actions run №201 / ID `49630512071` завершился `success`; commit `6f1f72ac8db0128f0ce3b23ec9858b95163f76e6`; artifact ID `16921544111`, SHA256 `87677c742e936e5a3d124852d6847b76ab1d5f5b6f9d57708cc2bc5abb46a771`.
- Новый `ndtp-msg-writers.md` seed scan по всем 22 state targets и четырём task callbacks снова не нашёл ни одной записи в MSG `0x20015496`, ни в task slot/cursor/callback fields, ни в соседние tracked descriptor fields. Direct +0x5DE operands остаются только read `0x08034032` и write `0x0803F04C`.
- Target-specific helper ABI scan (memcpy R0/R1/R2, memset R0/R1, bounded formatter R0/R1, formatter R0/R1/R2/R3) не выявил known write-helper destination внутри NDTP object, который пересекает +0x5DE. `0x08020D78` memcpy call из `0x0802BF5E` получает source object+0x697 в R1, destination R0 не восстановлен как NDTP pointer; это не подтверждённая запись в NDTP.
- Вызовы с R0=NDTP object из global state targets: `0x080432E4` только читает object+0x6B4 и выбирает строку для modem TX; `0x0804A7AA` только читает object+0x6B4/возвращает таблицу. Прямых writers MSG в этих путях нет.
- Дополнительная связь event-handler: `0x0804F492` сравнивает `[0x20014E58+0x20]` с первым word `[0x2001DF58]`; при совпадении вызывает `0x0803EBF0`, где hardcoded R8=`0x2001DF58`, и store `0x0803F04C` пишет byte в event-object+0x5DE=`0x2001E536`. Это показывает owner-gated event path, но ещё не доказывает, что owner pointer равен NDTP base `0x20014EB8` или что event object передаёт поле в NDTP object.
- Для проверки этой связи добавлены targets `0x0804F492`, `0x0803EBF0`, `0x08035A72` в `trace_ndtp_candidate_callees.py`. Commit `0232a844f625ae4e80ef41d194e457619133a111`; Actions run №202 / ID `49631470281` queued.
- Следующий шаг: восстановить writer/initializer глобального owner pointer `0x20014E78` и первого word event object `0x2001DF58`; установить, равны ли они `0x20014EB8` или другому context. Затем проверить, есть ли отдельный copy/event handoff от `0x2001E536` к NDTP MSG `0x20015496`. HEX не изменялся.


## Критическая коррекция: найден реальный NDTP MSG writer (2026-12-15)

- **Предыдущая атрибуция store `0x0803F04C` объекту `0x2001DF58` была ошибочной.** Линейный trace зафиксировал первоначальное значение R8, но не учёл последующее перезаписывание регистра.
- В функции `0x0803EBF0`: R8 сначала устанавливается в `0x2001DF58` инструкциями `0x0803EBF6/0x0803EBFA`; затем до MSG store он перезаписывается в `0x20014EB8`: `MOVW R8,#0x4EB8` в `0x0803EE80`, `MOVT R8,#0x2001` в `0x0803EE94`. Между `0x0803EE94` и `0x0803F04C` нет инструкций, изменяющих R8.
- Следовательно, `0x0803F04C: STRB R0,[R8,#0x5DE]` пишет **не в `0x2001E536`, а непосредственно в NDTP MSG `0x20014EB8+0x5DE = 0x20015496`**. Это подтверждённый writer.
- Источник R0: R7 материализуется как `0x20014960` (`MOVW` `0x0803EE78`, `MOVT` `0x0803EE8C`); `0x0803F018` выполняет `LDRB R0,[R7]`. До store `0x0803F04C` R0 не перезаписывается.
- Условие записи: `0x0803F01A` сравнивает R0 с `0x1C` (28); при `R0>28` выполняется branch на `0x0803F0D0` и store MSG пропускается. При `R0<=28` выполнение доходит до `0x0803F04C` и записывает код в `0x20015496`; затем `0x0803F050/0x0803F052` увеличивают object+0x658.
- В той же функции ветка `0x0803EF66..0x0803EF6E` может записать `0x1F` (31) в global selector `0x20014960`; такое значение выше 28 и не попадёт в MSG. Это конкретная объяснимая ветка, при которой MSG остаётся прежним/нулевым. Значения 0..28 принимаются, включая 0; код 0 может выглядеть как пустой MSG.
- Скрипт `firmware-analysis/trace_ndtp_msg_object.py` исправлен: теперь явно выводит R8/R7 provenance, отсутствие R8/R0 clobbers на интервалах до store, условие `<=28` и focused instruction windows. Commit `9815106b9c3f079c32ed228ef53f6e3fbf4aeb1b`. Требуется дождаться Actions run и проверить обновлённый `ndtp-msg-object-trace.md`.
- Исторические записи выше, утверждающие, что `0x0803F04C` пишет в отдельный event object `0x2001DF58`, считать superseded этой CFG/register-lifetime проверкой. Начальное использование `0x2001DF58` в начале функции реально, но оно не определяет base register в момент store.
- Следующий шаг: восстановить, какой из writers global selector `0x20014960` реально доминирует перед вызовом `0x0803EBF0`, и определить runtime conditions для значений 0..28 против sentinel values 30/31. Проверить ветку, которая устанавливает 31, и все caller paths `0x08035A8E` / `0x0804F4FC`. HEX не изменялся.


## Верификация MSG writer и ветки selector — run №203 (2026-12-15)

- Actions run №203 / ID `49632142910`, commit `9815106b9c3f079c32ed228ef53f6e3fbf4aeb1b`, job `152855847459` завершился `success`; artifact ID `16922772629`, SHA256 `7991141cb65047fa6c28700880d0e44936c7ba2c6f5ce95d294e0042ca73e901`.
- Обновлённый `ndtp-msg-object-trace.md` подтвердил точную register provenance: R8=0x20014EB8 на store `0x0803F04C`; R7=0x20014960; R0 загружается из selector в `0x0803F018`; compare `R0,#0x1C` в `0x0803F01A`; при `R0>28` ветка уходит на `0x0803F0D0`, иначе `STRB R0,[R8,#0x5DE]` пишет в `0x20015496`. Ошибочная старая атрибуция к 0x2001DF58 исправлена.
- Подтверждена конкретная invalid/sentinel ветка: при `0x2001EFD1==1` routine записывает `0x1F` (31) в global selector `0x20014960` на `0x0803EF6E`; 31 превышает порог 28, поэтому последующий writer пропускается и MSG не обновляется.
- `0x2001EFD1` устанавливается в 1 функцией `0x0803BF06` (store `0x0803BF10`); прямой caller `0x0802C8DE` вызывает её, если bit0 в `0x20013C8D` установлен. Global initializer `0x08058E98` устанавливает `0x20013C8D=1` на `0x08058EBC`; эта trigger byte в исследованных статических xrefs не имеет другого доказанного writer.
- `0x0802C8CC` — callback, который вызывает `0x0803BF06`; его pointer `0x0802C8CD` устанавливается в task-table fields `[r5+0xF8]`/`[r5+0x114]` функцией `0x080317FA`, если bit1 global `0x20013C78+0x3A8` или `+0x3A9` установлен. Global initializer задаёт `+0x3A8=0`; функция `0x0804B8F4` может менять bit1 `+0x3A8` и уведомляет scheduler через `0x0802BDA4`. Runtime включение callback пока не доказано.
- Другие selector writers: `0x0802C80E` записывает 30 (условие: global `0x20017A68` nonzero и NDTP `+0x5BA<=1`; затем вызывает `0x08042728/0x0804ACAE`), что также пропускает MSG из-за >28; `0x0802C83A` записывает 7, `0x0803EB5A` записывает 7 (оба значения проходят порог); `0x0803F06E` и `0x0803F74E` сбрасывают selector в 0; `0x0805323E` копирует значение из `0x20002C51`.
- Вывод: источник MSG найден. Пустое/нулевое поле может быть следствием selector=0 либо sentinel 30/31, который сознательно не копируется в MSG; чтобы назвать конкретную runtime причину, нужно определить активную ветку и значение `0x20014960` непосредственно перед `0x0803F018`. Статический анализ не подтверждает, какая ветка исполняется на плате.
- Следующий шаг: проследить, кто устанавливает `0x20013C78+0x3A8/+0x3A9` и `0x20017A68`, восстановить callers/conditions `0x0804B8F4`, `0x0802C8CC`, `0x0802C80E/0x0802C83A`, а также source `0x20002C51`. Не патчировать HEX до определения ожидаемого selector для проблемного сценария. HEX не изменялся.


## Связь selector=31 с task scheduler и config flag (2026-12-15)

- Callback `0x0802C8CC` не вызывается прямым BL: pointer `0x0802C8CD` устанавливается в task descriptors `[r5+0xF8]` и `[r5+0x114]` функцией `0x080317FA`, если bit1 global bytes `0x20013C78+0x3A8` или `+0x3A9` установлен. Scheduler loop `0x08031830` вызывает зарегистрированные callbacks через BLX `[r6+0xC]`.
- Global initializer `0x08058E98` задаёт halfword `0x20013C78+0x3A8 = 0`, то есть оба channel-enable flags (`+0x3A8/+0x3A9`) изначально выключены. `0x0804B8F4` может включать/выключать bit1 выбранного байта (R1 index 0/1, R0 normalized boolean 0/1) и вызывает scheduler notification `0x0802BDA4`.
- В ROM table around `0x0805DDE0` соседние pairs выглядят как name/handler: string `0x080609E4` = `"i"` paired with handler `0x0804B8F4`; string `0x08060A56` = `"mgt"` paired with handler `0x0804C51C`. Это указывает на config key `i` как возможный переключатель callback; exact runtime source/load path ещё не установлен. `mgt` handler `0x0804C51C` меняет `+0x3AA`, не `+0x3A8/+0x3A9`, поэтому не путать эти настройки.
- `0x0802C8CC` проверяет bit0 global `0x20013C78+0x15`; initializer `0x08058EBC` устанавливает его в 1. При включённом scheduler callback он вызывает `0x0803BF06`, который устанавливает event flag `0x2001EFD1=1`.
- Этот flag ведёт в `0x0803EBF0` sentinel branch: selector `0x20014960` устанавливается в 31 (`0x0803EF6E`), а MSG writer пропускает store, поскольку `31>28`. Поэтому статически восстановлена полная потенциальная цепочка: config key `i=1` -> enable +3A8/+3A9 -> scheduler invokes `0x0802C8CC` -> event flag=1 -> selector=31 -> skip `0x0803F04C` -> MSG остаётся прежним.
- Это объясняет пустой MSG для данного активного режима, но пока не доказано, что key `i` загружен/установлен в 1 на целевом устройстве. Следующий шаг — найти источник/loader значения `i` и все writes в `0x20017A68` (второй sentinel path selector=30), затем определить фактическое условие, которое срабатывает в пользовательском сценарии. Actions run №204 / ID `49634227554` queued для расширенного callee trace. HEX не изменялся.


## Источник sentinel selector=30: RECEIVE parser callback (2026-12-15)

- `0x0804AFC0` — line-oriented input parser: R4=input context object, R5=stream; `R8=0x0805D9EC` string table, handler table base `0x0805DADC`; при совпадении строки вызывает handler `[0x0805DADC + 4*index]` с R0=R4.
- Index 7 string pointer `0x0806197F` указывает на ASCII `RECEIVE`; соответствующий handler pointer в `0x0805DAF8` — `0x0804B183` (entry `0x0804B182`). Это подтверждено разбором обеих таблиц: index 7 name=`RECEIVE`, handler=`0x0804B182`.
- `0x0804B182` читает input context fields +0x138/+0x13C, normalizes them, и при нужной ветке устанавливает callback `0x0804B1FD` в global parser object `0x200140B0+0x5C0` (store `0x0804B1E6`).
- Callback `0x0804B1FC` читает второй символ строки по указателю из input context+0x13C; вычисляет `global[0x20017A68] = (char[1] == '1')`. Затем разбирает числовую часть и может вызывать `0x0804ACAE`.
- NDTP state function `0x0802C80E` проверяет этот global flag и NDTP `object+0x5BA`: если flag nonzero и `object+0x5BA<=1`, очищает flag, записывает selector 30 в `0x20014960` и вызывает `0x08042728/0x0804ACAE`. Поскольку 30>28, writer `0x0803F04C` пропускает обновление MSG `0x20015496`.
- Таким образом, второй конкретный путь пустого MSG: input parser получает строку `RECEIVE`, callback видит второй символ `'1'` -> flag `0x20017A68=1` -> NDTP state `+0x5BA<=1` -> selector=30 -> store MSG skipped. Это уже точная статическая цепочка от входного сообщения до sentinel, но runtime-содержимое `RECEIVE` и значение `+0x5BA` на плате неизвестны.
- Следующий шаг: проверить `0x08054236`/другие writers NDTP `+0x5BA` и выяснить, когда state переходит из 0/1 в 3; проследить, откуда приходит `RECEIVE` payload и в какой ветке устанавливается callback B1FC. HEX не изменялся.


## Уточнение по RECEIVE callback и state +0x5BA (2026-12-15)

- Важная проверка ABI/object identity: `0x0804CBB0` имеет единственного найденного прямого caller `0x0802DA5E`, который передаёт R1=`0x20014EB8`. Внутри `0x0804CBB0` на `0x0804CBC4` parser `0x0804AFC0` вызывается с R0=R5=`0x20014EB8`, R1=`0x20000078`; значит в этом подтверждённом NDTP parser path его R4=`0x20014EB8`.
- `0x0804B182`/`0x0804B1FC` callback setup использует другой base: `0x0804B1B8` materializes R4=`0x200140B0`, а `0x0804B1E6` stores callback `0x0804B1FC` at `0x200140B0+0x5C0 = 0x20014670`. Parser `0x0804AFC0` at `0x0804B084` loads callback from `[R4+0x5C0]`; в известном NDTP call path это `0x20015478`, не `0x20014670`. Его другой callback call at `0x0804B02C` loads `[0x200140B0+0x5B8] = 0x20014668`, также не `+0x5C0`.
- Следовательно, цепочка `RECEIVE -> 0x0804B182 -> callback 0x0804B1FC -> 0x20017A68` пока **не доказана как исполняемая в NDTP parser path**. B1FC действительно может писать `0x20017A68`, а NDTP state function `0x0802C7D4` действительно потребляет этот flag, но нужен отдельный caller path, который вызывает callback с R4=`0x200140B0` либо иным образом загружает `[0x20014670]`. Не считать предыдущий раздел подтверждением runtime-пути; он остаётся кандидатом.
- State byte NDTP `object+0x5BA` имеет несколько writers и является state machine, а не постоянным флагом: `0x0804AFBA` сбрасывает в 0; `0x08054248` переводит 0->3; `0x0804D1B0` переводит 1->2; `0x0804D1D0` переводит 3->4; state targets `0x0804D200/0x0804D27E/0x0804D472` также пишут dynamic values через `0x0804D2C0/0x0804D4A2/0x0804D4EA/0x0804DED2`; `0x0804D034` сбрасывает в 0. `0x0802C7D4` sentinel30 path активен только при `+0x5BA<=1`.
- Следующий шаг: доказать, где и с каким R4 вызывается generic callback load `0x0804B084`, и найти все reads/writes `0x20014670`; отдельно восстановить state transitions +0x5BA и runtime order между `0x0802C7D4`, `0x0803EAE0` и `0x0803EBF0`. HEX не изменялся.


## Run №204: task callback gate и valid selector producers (2026-12-15)

- Run №204 / ID `49634227554`, commit `1edd6492eed2fdc849933b6e80fca8bec23fe2bd`, artifact `16924593258`, SHA256 `d92eb1e322a7ce1c1094f048d6d6a42d6431a0a3db4812fe529b91c0fa74f00c` завершился `success`.
- `0x0802C8CC` не имеет прямых BL/BLX callers: это scheduler callback. Он проверяет bit0 `0x20013C78+0x15` и при установленном бите вызывает `0x0803BF06`; тот единственным прямым store `0x0803BF10` устанавливает `0x2001EFD1=1`.
- `0x080317FA` регистрирует Thumb callback `0x0802C8CD` в task slots `+0xF8/+0x114`, если bit1 `0x20013C78+0x3A8/+0x3A9` установлен; `0x08031830` обходит task table `0x20000354` с stride `0x1C` и вызывает непустые `[slot+0x0C]` через BLX. Global init `0x08058E98` выставляет `+0x3A8/+0x3A9=0`; setter `0x0804B8F4` способен менять bit1 этих bytes, но его runtime caller/config load ещё не найден.
- Подтверждены valid selector source writes в `0x20002C51`: handlers `0x0804A0C2/0x0804A0DA/0x0804A0F2/0x0804A10A/0x0804A122` записывают соответственно 2/9/14/21/25 и передают descriptors в dispatcher `0x08032FD0`. Эти значения лежат в допустимом диапазоне `<=28`.
- `0x08043978` и соседние handlers изменяют индекс `0x20002C51` с ограничением и выбирают entry из table `0x0805C144` (stride `0x10`), затем обновляют global callback pair `0x20002C80+8`. Callback `0x08053224` читает `0x20002C51`, копирует его в selector `0x20014960` и tail-branches в `0x08032FD0` с descriptor `0x0805C304`.
- `0x08032FD0` — generic dispatcher: сохраняет текущий descriptor pointer в `0x2000000C`, сбрасывает state fields `0x2001F128+0x2C/+0x2E`, копирует callback list из descriptor `[r0+0x18]` в `0x20002C80[]`, затем вызывает `[r0+0x14]` при ненулевом значении. Это связывает selector callbacks с дальнейшим event processing.
- Итого: при нормальных event handlers selector получает коды 2/7/9/14/21/25 и writer `0x0803F04C` их сохраняет в MSG; special values 30/31 сознательно отсекаются условием `<=28`. Пустой MSG соответствует отсутствию valid event code либо одному из sentinel/zero paths; точный runtime selector ещё неизвестен.
- Следующий шаг: восстановить owners/registration для callback descriptor family `0x0805C624` и thunk `0x08053224`; проследить writers `0x20002C51` до конкретных event inputs и выяснить, какой path доминирует перед `0x0803F018`. HEX не изменялся.


## Уточнение owner path для callback 0x08053224 (2026-12-15)

- Generic object processor `0x0805315C` loads runtime object pointer from global `0x200148B4`; callback invocation at `0x080531DE/0x080531E0` loads `[object+0x5C]` and BLX, then on zero result may call `[object+0x60]`.
- Constructor `0x08051FD6` allocates 0x64-byte object, stores pointer in `0x200148B4`, and writes R1/R2 into object fields +0x5C/+0x60 via `STM [object+0x58],{R0,R6,R8}`. Its two statically found callers pass different callbacks: `0x0804A17E` passes R1=`0x0804FD5D`, R2=0; tail caller `0x08059048` passes R1=`0x0802CAE1`, R2=`0x08040D27`. Neither known call installs `0x08053224`.
- `0x08053224` body itself does read `0x20002C51`, write `0x20014960`, and dispatch descriptor `0x0805C304`; pointer `0x08053225` occurs in descriptor family `0x0805C624..0x0805C720`. However, these facts do **not** prove that it is installed in `[0x200148B4-object+0x5C]`; constructor callers above show otherwise for the two known initialization paths. Its actual owner/indirect invocation path remains unresolved.
- Therefore treat `0x08053224` as a confirmed selector producer but not yet as the active callback of global object `0x200148B4`. Next: trace the table/descriptor family containing `0x08053225`, locate its consumer/constructor, and resolve whether it is active in the NDTP message path. HEX unchanged.


## Источник event flag `0x2001E274` и расписание NDTP event handler (2026-12-15)

- `0x08035A72` вызывается из main loop `0x08058750`; он проверяет byte `0x2001E274`, если он ненулевой — очищает его и tail-branches в NDTP event handler `0x0803EBF0`. Main loop также вызывает task scheduler `0x0803185C` на `0x08058724`.
- Единственная обнаруженная прямая запись event flag `0x2001E274` находится в `0x08039DBE`: в функции `0x08039B5C` после преобразования входного значения helper `0x0802BA6C` сравнивается новое значение с предыдущим `[0x2001E264+4]`; при изменении новое значение сохраняется и устанавливается `0x2001E274=1`. В начале функции flag очищается; если global mode `0x20013C78+0x3D6` равен 0 или 3, функция выходит без формирования события.
- `0x08039B5C` вызывается из `0x0804C30A` (инициализационный path, caller `0x08020332`) и из `0x08054682` (state-change path). Следовательно, обычный вызов `0x0803EBF0` event-driven: новое преобразованное значение должно отличаться от сохранённого, а mode не должен быть 0/3.
- Уточнён scheduler callback `0x0802C8CC`: registration stores его pointer в task records по offsets `0xF8` и `0x114` (разница 0x1C), то есть в callback field `+0x18`; `0x0803185C` обходит task records и вызывает `[record+0x18]` через BLX при срабатывании timeout/counter ветки. Это не безусловный periodic callback: он условен на flags `0x20013C78+0x3A8/+0x3A9` и task timeout. При вызове `0x0802C8CC` через `0x0803BF06` устанавливает отдельный flag `0x2001EFD1`, который event handler преобразует в selector31.
- Таким образом, есть два уровня условий: событие `0x2001E274` возникает при изменении входного значения; внутри event handler специальная ветка selector31 возможна только если дополнительно сработал timeout callback и установлен `0x2001EFD1`. Если ни один valid selector code не выставлен, MSG остаётся нулевым/предыдущим; если выбран 30/31, запись пропускается.
- Следующий шаг: восстановить происхождение входного значения, преобразуемого в `0x08039B5C`, и точный режим `0x20013C78+0x3D6`; затем проследить, какой selector producer выполняется до `0x0803F04C`. HEX не изменялся.


## Ключевой gate RTC event: конфигурация `time_set` (2026-12-15)

- Найдена config-handler table `0x0805DE40+`: entry `time_set` at `0x0805DE58` points to handler `0x0805464D` (entry `0x0805464C`); entry `time_sync` at `0x0805DE68` points to `0x0805468B`. Отдельная command table `0x0805EF44` maps command `timeset` to `0x08054C0B` and `timesync` to `0x08054C13`.
- `time_set` handler `0x0805464C` parses input through `0x08020B14`; accepts only values 0..7 (`TST value,#0xF8`), stores byte into `0x20013C78+0x3D6 = 0x2001404E`, notifies config observer via `0x0802BDA4`, then immediately checks mode: if `0` or `3`, calls RTC setup path `0x08039B0E`; otherwise calls RTC change-detection path `0x08039B5C`.
- `0x08039B5C` itself also suppresses event processing for mode 0 or 3. For other values, it reads RTC via `0x080520B8` (peripheral `0x40002800`), converts date/time fields, compares the new time value with stored previous value at `0x2001E268`, and sets event flag `0x2001E274=1` only when the converted value changes. Main loop polls this flag and invokes `0x0803EBF0`.
- Следовательно, найден конкретный конфигурационный gate для обычного RTC-driven MSG update: `TIME` mode 0 или 3 блокирует event flag; допустимые активные значения — из диапазона 1,2,4,5,6,7. Это не доказывает, что именно этот путь является единственным источником MSG, но даёт точное проверяемое условие. Default initializer `0x08058E98` не задаёт `+0x3D6`, поэтому при нулевом BSS значение по умолчанию — 0 до получения `time_set`.
- Не менять `time_set` вслепую: назначение каждого режима 1/2/4/5/6/7 ещё не восстановлено. Следующий шаг — разобрать потребителей TIME mode (особенно `0x08045E80`, `0x08039F84`, `0x08039FA0`) и выяснить, какой режим предназначен для нормального NDTP event flow. HEX не изменялся.


## Уточнение семантики TIME modes

- Status formatter `0x08050630` emits `!TDS:%u,!FIL:%u,!MGT:%u,!TIME:%u`; последний аргумент берётся из `0x20013C78+0x3D6`. Значит `+0x3D6` действительно является публично отображаемой конфигурацией TIME, а не случайным state byte.
- Predicate `0x08039F84` возвращает true для TIME mode >=4. Он используется NDTP state paths `0x0804CE9C`, `0x0804DDE8`, `0x0804DE52`; при mode>=4 код входит в modem-time branch и отправляет AT-команды `AT+CTZU=1` (`0x08061EE7`) и `AT+CCLK?` (`0x08061F3F`). Это подтверждает, что modes 4..7 включают cellular/modem time handling.
- Predicate `0x08039FA0` вычисляет mask `0x63 >> (mode-1)` для modes1..7; он выделяет modes 1,2,6,7. Точные значения/источники для каждого режима пока не назначены; не интерпретировать их как GPS/NTP без дополнительных callers.
- Практическая проверка без патча: получить текущий status `!TIME`/config `time_set` и проверить значение. `0` или `3` блокируют RTC-driven event generation; `4..7` активируют modem-time handling; для `1/2` event path включается, но точная семантика режима требует дополнительного анализа. HEX не изменялся.


## Уточнение selector decision внутри `0x0803EBF0`

- Event handler `0x0803EBF0` сам формирует/проверяет selector перед MSG store. В ветке `0x0803EF02..0x0803EF24` при `0x2001EFD1==1` flag очищается и в `0x20014960` записывается 31; далее эта ветка уходит к завершению без валидного MSG store. В другой ветке `0x0803EF3A..0x0803EF58` устанавливаются selectors 10 или 16 в зависимости от event-object fields; `0x0803EF6E` повторно устанавливает 31 при активном flag.
- В ветке `0x0803F01A..0x0803F056` проверяется selector `<=0x1C`; только тогда выполняется `strb [0x20014EB8+0x5DE]` в `0x0803F04C`. Это окончательно подтверждает, что пустой MSG может быть следствием selector=0/старого значения либо sentinel31/30, а не отсутствия самого store instruction.
- `TIME mode` влияет на запуск event handler через RTC change flag; selector choice внутри handler дополнительно зависит от event-object state и timeout/config flags. Следующий анализ — восстановить, какой event-object field/selector path соответствует ожидаемому пакету, и связать его с конкретным входным событием. HEX не изменялся.


## Критическая коррекция object identity: `0x0803F04C` НЕ пишет NDTP MSG (2026-12-15)

- Ранее в промежуточном анализе ошибочно отождествлён event-handler object с NDTP object. Это неверно: в `0x0803F04C` базовый указатель — `0x2001DF58`, поэтому store `[base+0x5DE]` адресует `0x2001E536`, а не NDTP MSG `0x20015496`.
- NDTP object base по CFG остаётся `0x20014EB8`; NDTP MSG `+0x5DE` — `0x20015496`. Builder read в `0x08034032` подтверждён для этого адреса. На текущем наборе доказательств **прямой writer `0x20015496` не найден**.
- Все предыдущие записи PLAN, которые трактовали `0x0803F04C` как прямую запись NDTP MSG или выводили, что selector<=28 гарантирует заполнение `0x20015496`, считать superseded этой коррекцией. `0x0803F04C`, `0x0803EBF0`, RTC event flag `0x2001E274`, TIME mode `0x2001404E` и selector `0x20014960` относятся к отдельному event-handler path с объектом `0x2001DF58`; их связь с NDTP MSG пока не доказана.
- Сами факты о TIME config остаются верными для event-handler path: `time_set` допускает 0..7, mode0/3 блокирует RTC-change event; `0x08039B5C` обновляет event flag при изменении RTC value; scheduler `0x08035A72` запускает `0x0803EBF0`. Но это пока не объясняет байт `0x20015496`.
- Следующий приоритет возвращён к исходной цели: (1) проследить dataflow от event object `0x2001DF58` к NDTP object `0x20014EB8`, проверить memcpy/descriptor/DMA/copy helpers; (2) отдельно построить исчерпывающий interprocedural write provenance именно для `0x20015496`; (3) сохранить только writers с вычисленным destination range, пересекающим этот адрес. Не патчировать HEX до обнаружения реального writer.
- Причина коррекции: при просмотре `ndtp-msg-object-trace.md` и повторной проверке object base выяснено, что `0x0803F04C` destination — `0x2001E536`; это согласуется с ранним выводом run194/run195, который ошибочно был переинтерпретирован в более позднем анализе. HEX не изменялся.


## Новый поиск writers через входящие modem-command handlers (2026-12-16)

- [x] Выявлен дополнительный путь, ранее не закрытый NDTP MSG scan: `0x0804AFC0` принимает входной поток, собирает строку команды и по parallel tables `0x0805D9EC` (имена) / `0x0805DADC` (handler pointers) вызывает до 60 handler entries через `BLX R1` в `0x0804B12E`, передавая NDTP object в R0.
- [x] В отчёте run195 подтверждены handler entries для 60 AT/modem response patterns; среди них `0x08053A88` (generic command parser), `0x0804B580` (HTTPACTION), `0x0804B5AA` (HTTPHEAD), `0x08044890` (DOWNLOAD), `0x0804F47C` (NETOPEN) и другие. Эти обработчики получают object pointer и потому требуют отдельного memory-effects scan.
- [x] Добавлен `firmware-analysis/trace_ndtp_command_handlers.py`: читает обе таблицы, анализирует все уникальные ненулевые handler targets, рекурсивно проходит прямые вызовы до глубины 3, отслеживает константные aliases NDTP object и пишет диапазоны STR/ST* stores, которые перекрывают MSG `0x20015496`.
- [x] Добавлен workflow step `Trace NDTP modem-command handler writers` и включение `ndtp-command-handler-trace.md` в artifact.
- [x] Script commit: `d504bf49bcd284ea618c3d9b07dcaf7e1842c9e4`; workflow commit: `fb4daeb2713d8f7e4c6601b79c36e13e29ff68b7`.
- [ ] Actions run №206 / ID `49714306894` и run №207 / ID `49714322773` созданы на последовательных commits; на момент записи оба queued. Run207 включает обновлённый workflow. Не делать вывод о результатах сканирования до artifact.
- Следующий шаг: дождаться run207, проверить `ndtp-command-handler-trace.md`; при MSG overlap пройти точную caller/callee chain и вычислить фактический write range. Если direct hits отсутствуют, расширить анализ на indirect callback targets и указатели, загруженные из mutable RAM.
- HEX не изменялся.


## Окончательная верификация NDTP MSG writer по run №205 и продолжение selector provenance (2026-12-16)

- [x] Run №205 / ID `49634227554`, commit `1edd6492eed2fdc849933b6e80fca8bec23fe2bd`, job `152863337254` завершился `success`; artifact ID `16924593258`, SHA256 `d92eb1e322a7ce1c1094f048d6d6a42d6431a0a3db4812fe529b91c0fa74f00c`, скачан в `/mnt/data/gd32f450-analysis-run205.zip`, распакован в `/tmp/fw205`.
- **Критическая коррекция:** исторический подраздел выше «0x0803F04C НЕ пишет NDTP MSG» считать ошибочным и superseded. Полный CFG/register-lifetime trace в `ndtp-msg-object-trace.md` доказывает:
  - В `0x0803EBF0` R8 первоначально = `0x2001DF58`, но перезаписывается в `0x0803EE80` (MOVW #0x4EB8) и `0x0803EE94` (MOVT #0x2001), после чего R8=`0x20014EB8`.
  - Между `0x0803EE94` и `0x0803F04C` нет записи в R8.
  - R7=`0x20014960`; `0x0803F018` загружает из него selector в R0. До store `0x0803F04C` R0 не изменяется.
  - `0x0803F01A` проверяет `R0<=0x1C` (28). При `R0>28` переход на `0x0803F0D0` пропускает store; иначе `0x0803F04C: STRB R0,[R8,#0x5DE]` пишет точно в `0x20014EB8+0x5DE = 0x20015496`. Это подтверждённый реальный writer NDTP MSG.
  - После успешной записи `0x0803F050/0x0803F052` увеличивают NDTP `object+0x658`.
- Значения selector:
  - Валидные producer paths включают 2/9/14/21/25 через handlers `0x0804A0C2/DA/F2/10A/122`, 7 через `0x0802C83A` и `0x0803EB5A`, а event handler может формировать 10/16.
  - Sentinel 31 устанавливается в `0x0803EF6E`, когда `0x2001EFD1==1`; 31>28 и MSG store пропускается.
  - Sentinel 30 устанавливается в `0x0802C80E`, когда `0x20017A68!=0` и NDTP `+0x5BA<=1`; 30>28 и MSG store пропускается.
  - Selector 0 также проходит порог и записывается как нулевой байт; поэтому «store выполнился» не означает «MSG стал непустым».
- Event handler вызывается из main loop через `0x08035A8E`, когда `0x2001E274` выставлен, и из второго owner/state path через `0x0804F4FC`. RTC-driven flag path зависит от `TIME` mode `0x20013C78+0x3D6`: режимы 0 и 3 подавляют событие; допустимые для event path режимы — 1,2,4,5,6,7. Начальное BSS значение TIME — 0, пока конфигурация не загрузит другое.
- Дополнительная проверка task-slot callbacks: `0x080437A4` очищает slot callback перед builder call; другие установки `0x08043814/0x0804383C/0x08043860/0x080438E8` указывают на `0x0803DF0E/0x08036588/0x0803DE8E/0x0803DEC8`. Их тела проверяют slot state и/или обновляют счётчики `+0x5EC/+0x5F6/+0x5F8`, но не пишут MSG.
- Найдена дополнительная owner-table зацепка: raw records `0x0805ECC0` и `0x0805ECD0` содержат общий callback pointer `0x0804F493` (entry `0x0804F492`), context pointers соответственно `0x2001DF58` и `0x20014EA8`, а также follow-up handlers `0x0804F7E2` и `0x0804F778`. `0x0804F492` проверяет owner/state и может передавать управление в `0x0803EBF0`; происхождение таблицы и runtime выбор записи ещё не доказаны.
- [x] Добавлены `0x0804F778` и `0x0804F7E2` в targets `firmware-analysis/trace_ndtp_candidate_callees.py`. Commit `29265ca8e6664dbac0664727ee99e060ba985199`; run №208 / ID `49715301629` queued для разбора этих handler bodies.
- [ ] Run №207 / ID `49714322773` (commit `fb4daeb2713d8f7e4c6601b79c36e13e29ff68b7`) выполняется; job `153142240823`, 20 шагов завершено, активен `Inspect NDTP candidate callees`. Он включает отдельный trace 60 modem-command handlers; проверить artifact после завершения.
- Следующий приоритет: определить, какое значение реально попадает в `0x20014960` перед `0x0803F018`, и какой из gates активен: TIME mode/RTC event, owner-state callback, sentinel31 scheduler flag, sentinel30 RECEIVE flag, либо selector 0. Для этого разобрать `0x0804F778/0x0804F7E2`, owner table `0x0805ECC0`, и установить source/runtime value для `0x2001EFD1`, `0x20017A68`, `0x20002C51`, `TIME` mode. Не патчировать HEX без целевого runtime selector.
- Исходный HEX не изменялся.


## Результаты сканирования 60 modem-command handlers — run №207 (2026-12-16)

- [x] Run №207 / ID `49714322773`, commit `fb4daeb2713d8f7e4c6601b79c36e13e29ff68b7`, job `153142240823` завершился `success`; artifact ID `16960974906`, SHA256 `f7e3b457daa5d925fe6ca00a7fd06ff3f4727444547ca88223da297e0b4cc498`, скачан в `/mnt/data/gd32f450-analysis-run207.zip`, распакован в `/tmp/fw207`.
- [x] `ndtp-command-handler-trace.md`: разобраны 60 table entries, 46 уникальных handler targets, прямые вызовы до глубины 3. Ни один доказанный store через NDTP object/interior alias не перекрывает MSG `+0x5DE`; прямых object-alias MSG writers среди этих modem-command handlers нет.
- [x] Обнаружены важные stores в NDTP `+0x5BA`, напрямую связанные с условием sentinel30 в `0x0802C7D4`:
  - `0x0804AFB4` (BUSY/NO CARRIER, table indices 19–22) безусловно пишет 0 в object+0x5BA.
  - `0x0804CBA4` (MISSED_CALL, index 51) безусловно пишет 0 в object+0x5BA.
  - `0x0804B374` (RING, index 18) вычисляет значение и пишет его в object+0x5BA; точное вычисленное значение зависит от трёх глобальных SIM/status checks и требует полного body trace.
- [x] Handler index 7 (`0x0804B182`, имя в таблице не распознано) обновляет object+0x5C4/+0x5C6/+0x5B4/+0x5B6/+0x5B8 и object callback +0x5C0; вероятно связан с receive/data path, но назначение и runtime callback target ещё не подтверждены.
- [x] Следствие: modem-command handlers не являются прямым MSG writer, однако BUSY/NO CARRIER/MISSED_CALL/RING меняют поле +0x5BA, которое участвует в gate `0x0802C7D4`: при `0x20017A68!=0` и `+0x5BA<=1` selector становится sentinel 30 и writer `0x0803F04C` пропускается.
- [ ] Run №210 / ID `49715664687` добавляет к callee report полные тела `0x0804AFB4`, `0x0804B374`, `0x0804CBA4`, `0x0804B182`, callback `0x0804B1FC` и selector function `0x0802C7D4`; проверить после выполнения.
- [ ] Run №211/212 добавляют global XREF scan для `0x20017A68`, `0x2001EFD1`, `0x2001E274`, TIME mode `0x2001404E`, SEL mode `0x20013E6E`, config flags `0x20014020/21`, `0x20002C51` и owner pointers. Проверить artifact run212.
- Исходный HEX не изменялся.


## Коррекция GNSS/NMEA owner-table interpretation и полный callback gate (2026-12-16)

- **Поправка к подразделу выше про 0x0805ECC0/0x0805ECD0:** эти адреса — не начала записей. Правильная таблица начинается с `0x0805ECB4`, stride `0x10`, 9 записей. Она регистрируется в parser object `0x2001789C` вызовом `0x0804F90E` из `0x0804A842` (R0=`0x2001789C`, R1=`0x0805ECB4`, R2=9).
- Точная структура записи: +0 string pointer, +4 context pointer, +8 per-sentence parser handler, +0xC optional common callback.
- Записи, относящиеся к common event callback:
  - Entry 0, `G*GGA`: context `0x20014E58`, parser handler `0x0804F610`, common callback `0x0804F493` (Thumb entry `0x0804F492`).
  - Entry 1, `G*RMC`: context `0x2001DF58`, parser handler `0x0804F7E2`, common callback `0x0804F493`.
  - Entry 2, `G*GSA`: context `0x20014EA8`, parser handler `0x0804F778`, common callback NULL.
  - Entries 3–8: GPGSV, GLGSV, GBGSV, GAGSV, G*TXT, PMTK011; common callback NULL.
- Следовательно, предыдущее утверждение, что common event callback установлен на GSA, неверно. Он установлен только на GGA и RMC; GSA parser обновляет свой context, но этот table path не вызывает `0x0804F492`.
- Generic parser `0x0804F924` после совпадения sentence prefix вызывает handler из entry+8, получает его return code, затем при ненулевом entry+0xC вызывает common callback с R0=parser object, R1=context pointer, R2=handler return code. GGA handler `0x0804F610` возвращает 1; RMC handler `0x0804F7E2` возвращает 2; GSA handler `0x0804F778` возвращает 3, но common callback у него отсутствует.
- `0x0804F492` сначала проверяет TIME mode через `0x08039DC4` (разрешены режимы, отличные от 0 и 3), затем проверяет byte `0x2001E273` через `0x08039DE0`. Далее handler выставляет bit0/bit1 в `0x20017920` для кодов 1/2. Только когда оба бита установлены, owner check `[0x20014E98] == [0x2001DF58]` проходит и прочие проверки успешны, он выставляет bit2 и вызывает `0x0803EBF0`.
- Это уточняет необходимую цепочку: валидный TIME mode + ненулевой `0x2001E273` + успешные GGA и RMC parsing + owner/state match + selector `<=28). Если GGA или RMC не приходит/не парсится, либо любой gate не проходит, этот NMEA path не обновляет NDTP MSG. GSA/GSV сами по себе не запускают common callback.
- Следующий анализ: добавить GGA parser `0x0804F610` в candidate-callee trace; выяснить writer `0x2001E273`, runtime значения `0x20017920`, `0x20014E98`, `[0x2001DF58]` и происхождение TIME mode. Не делать вывод о фактическом GPS reception без runtime trace/log.


## Selector gates: RECEIVE, EFD1, RTC-valid flag and NMEA GGA/RMC — runs №210–214 (2026-12-16)

- [x] Run №210 / ID `49715664687`, commit `41a488bdb4e53e9151aefa576a2e793403b82690`, job `153146633655`, artifact `16961907002`, SHA256 `850506b89a3a8c37c9c72955b03a65e9178ac2629f59e5db3dce871fa56fae88`, success.
- [x] Candidate-body trace подтверждает `0x0804B1FC` — callback для modem-command handler `RECEIVE` (index 7). В альтернативной ветке по адресу `0x0804B222` управление идёт в блок `0x0804B284`; этот блок проверяет payload и в `0x0804B2CE` записывает в `0x20017A68` 1 только если второй байт payload равен ASCII `'1'`. Не путать этот store с линейным body до общего return в `0x0804B282`: это CFG-альтернативная ветка той же callback routine.
- [x] `0x0802C7D4` читает `0x20017A68`; если flag ненулевой и NDTP `+0x5BA<=1`, очищает flag, записывает selector 30 в `0x20014960` и вызывает `0x08042728/0x0804ACAE`. 30>28, поэтому NDTP MSG store пропускается. Однако у `0x0802C7D4` нет найденного direct BL/BLX caller или статической raw Thumb-pointer reference; runtime reachability этой ветки пока не доказана. Другие writers `0x0802C802/0x0802CA0E` очищают receive flag; `0x0804EE8A` также очищает его.
- [x] Run №212 / ID `49715805119`, commit `497eb20fc7ac58a4f3897a157655a024e64a391c`, job `153147100708`, artifact `16962001354`, SHA256 `b18e93c8dcdf5112929bbdb8260886b026dca25cd757d7fa729e2c0ea07b237e`, success. Multi-global XREF scan добавлен в `firmware-analysis/trace_selector_event_globals.py`.
- [x] Global XREF scan подтвердил writers:
  - `0x20017A68`: set в `0x0804B2CE`, clears в `0x0802C802`, `0x0802CA0E`, `0x0804EE8A`.
  - `0x2001EFD1`: set в `0x0803BF10`, clears в `0x0803EF1E` и `0x0803EF68`. Callback `0x0803BF06` вызывается через scheduler callback `0x0802C8CC`; при EFD1=1 event handler выставляет selector 31 (sentinel) и MSG store пропускается.
  - `0x2001E274`: conditional set в `0x08039DBE`, clears в `0x08035A88` и `0x08039B7A`.
  - `0x2001404E` TIME mode: записи `0x08042FD8` и `0x08054664`; чтения в RTC/NMEA gate helpers.
  - `0x20013E6E` SEL mode: writer `0x0805313C`.
  - `0x20014020/0x20014021` config i flags: writers `0x08042F32`, `0x08042F40`, `0x08058F26`.
  - `0x20017920` GGA/RMC callback mask: writes `0x0804F4BC`, `0x0804F4E4`, `0x0804F4F6`, `0x0804F506`.
  - `0x20014E98` owner pointer: только один constant-proven read `0x08050B8C`; writer не найден. `[0x2001DF58]` читается в `0x08042A3E`, `0x0804F4D0`, `0x08050B90`; direct writer не найден.
- [x] Run №214 / ID `49716606368`, commit `f303089629226138586a0a0e63963e0832dfcee6`, job `153149760989`, artifact `16961747087`, SHA256 `f0fe3beefd35c617146885f7e57a4d0da18afd1cb724accd003903c28e3293be`, success. Важнейшая находка: byte `0x2001E273`, который проверяет `0x08039DE0`, не только читается — его set/clear пути найдены:
  - clear в `0x08052400`;
  - set в `0x080525B0` после успешного `0x08039DEC` time update;
  - оба stores находятся в routine `0x08052350`.
- [x] `0x08052350` вызывается modem response handlers:
  - `0x08041EB0` — table index 52, response `CCLK`, callsite `0x08041F22`, R0=1;
  - `0x08042864` — table index 53, response `CNTP`, callsite `0x080428D6`, R0=1.
  После успешного разбора и при разрешающем global enable `0x20015CAD!=0` routine выставляет `0x2001E273=1`; mode2 call из `0x080454C8` очищает flag. Следовательно, NMEA callback gate зависит не только от TIME mode, но и от успешного CCLK/CNTP time response.
- [x] Совокупный доказанный NMEA event gate: parser object `0x2001789C` с table `0x0805ECB4`; GGA entry (handler `0x0804F610`, callback `0x0804F492`, return code 1) и RMC entry (handler `0x0804F7E2`, тот же callback, return code 2). Callback `0x0804F492` требует TIME mode не 0/3, `0x2001E273!=0`, оба GGA/RMC bits в `0x20017920`, затем owner equality `[0x20014E98]==[0x2001DF58]`; только после этого вызывает `0x0803EBF0`, где selector проходит порог <=28 и записывается в MSG.
- [ ] Следующий шаг: выяснить writers/инициализацию `0x20015CAD`, runtime значения owner pointer `0x20014E98` и `[0x2001DF58]`, а также точный источник selector перед `0x0803F018`. Проверить scheduler path к sentinel31 и reachability `0x0802C7D4`; не считать sentinel30 активным без доказанного caller.
- [ ] Runs №215/216 добавляют глобальный scan для `0x20015CAD`/`0x2001792C` и подробный callee trace для CCLK/CNTP/NMEA parser/time update functions; проверить после завершения.
- Firmware HEX не изменялся.


## Уточнение time-sync enable и GGA/RMC comparison field — runs №215/216 (2026-12-16)

- [x] Run №215 / ID `49717460725`, commit `6c4d113f527213b1fe3103319d09a91e3cc1b90d`, artifact `16962763678`, SHA256 `e892b587e3dcf417b15e63a1a45c0738babf51edde4e6e4ad4d8b9f0cb736cc9`, success. XREF дополнен для `0x20015CAD` и `0x2001792C`.
- [x] `0x20015CAD` — enable flag, который проверяет `0x08052350` перед обработкой CCLK/CNTP time response:
  - reset to 0 в `0x08040F7E` (startup/reset path);
  - set to 1 функцией `0x080325EA`, callsite `0x08045C6E`;
  - clear to 0 функцией `0x080325DC`, callsite `0x08045CE6`.
  - Callsite block находится в configuration handler, который также обрабатывает APN/Login/Pass поля; связь flag с конкретным APN/config condition вероятна по контексту, но точное условие ещё требуется подтвердить. Пока называть flag time-sync enable допустимо по его использованию в `0x08052350`, но не утверждать конкретную внешнюю настройку без дальнейшего CFG.
- [x] `0x2001792C` — GGA parser status flag: GGA handler `0x0804F610` читает его в `0x0804F66E/0x0804F67E`, устанавливает 1 в `0x0804F6B8` после успешных coordinate/quality checks; повторно читает в `0x0804F6F0`.
- [x] Run №216 / ID `49717479748`, commit `b594c22f4e2186187074a5faf9b0531ceab4b837`, artifact `16962092256`, SHA256 `519b3ed3eb57a94978a746b965045c58dff729cbcc5a9ca91d4774faab0415f9`, success. Candidate report расширен для `0x08052350`, CCLK/CNTP handlers, generic NMEA parser и time-response caller.
- **Важная коррекция к owner comparison в подразделе выше:** common callback `0x0804F492` сравнивает не `0x20014E98`, а `0x20014E78` с `[0x2001DF58]`:
  - `MOVW/MOVT R0=0x20014E58`; `LDR R0,[R0,#0x20]` => read `0x20014E78`;
  - `MOVW/MOVT R1=0x2001DF58`; `LDR R1,[R1]` => read `0x2001DF58`.
  - При mismatch callback очищает bit2 в mask `0x20017920` и возвращается; при match и обоих GGA/RMC bits продолжает к event handler.
  - `0x20014E98` — отдельное поле GGA context+0x40, читаемое в `0x08050B8C`; оно не участвует в этом сравнении. Значение/семантика пары `0x20014E78` и `0x2001DF58` пока не определены; не называть её timestamp или owner без доказательства.
- [x] Уточнена временная gate chain:
  1. TIME mode `0x2001404E` должен быть не 0 и не 3 (`0x08039DC4`).
  2. `0x20015CAD` должен быть ненулевым, иначе `0x08052350` не обрабатывает modem time response.
  3. CCLK handler `0x08041EB0` или CNTP handler `0x08042864` вызывают `0x08052350` с mode1; при успешном разборе выставляется `0x2001E273=1` в `0x080525B0`. Mode2 call из `0x080454C8` очищает validity в `0x08052400`.
  4. Затем common callback должен получить оба return codes GGA=1 и RMC=2, и comparison `0x20014E78 == [0x2001DF58]` должен пройти.
  5. Только тогда вызывается `0x0803EBF0`, который пишет selector в NDTP MSG при selector<=28.
- **Практический вывод-гипотеза:** если после startup `0x20015CAD` остаётся 0 (его reset path подтверждён), либо TIME mode остаётся 0/3, то CCLK/CNTP validity gate не открывается и NMEA common callback не вызывает MSG writer. Это сильная статическая причина пустого MSG, но фактическое состояние config/runtime без лога устройства пока неизвестно.
- [ ] Run №217 добавляет `0x20014E78` в multi-global XREF, чтобы установить все прямые reads/writes GGA/RMC comparison field.
- Следующий шаг: восстановить точный CFG/условие, которое вызывает `0x08045C6E` и включает `0x20015CAD`; определить, кто вызывает mode2 reset `0x080454C8`; проверить значение TIME mode и CCLK/CNTP response в runtime. Отдельно выяснить, кто формирует selector `0x20014960` перед `0x0803F018`.
- Firmware HEX не изменялся.


## Результат GGA/RMC comparison-field XREF — run №217 (2026-12-16)

- [x] Run №217 / ID `49718223537`, commit `4b9135faed664d9eed575e3d7a611355443a6708`, job `153155102676`, artifact `16962144301`, SHA256 `a8e6649107f161420b20747bcfb58ebf7b09ea7767177c65640655ffd545953c`, success.
- [x] Global XREF для `0x20014E78` подтвердил один writer: `0x0804F61A` (GGA parser, store через context pointer R8 +0x20). Прямые reads: `0x0804F66E`, `0x0804F6F0`, `0x0804F4CE` (common callback сравнение).
- [x] Common callback сравнивает содержимое `0x20014E78` с содержимым `0x2001DF58`, а не адреса объектов. Поэтому прежнее описание этого условия как pointer/owner equality было неверным. Корректное обозначение — **GGA/RMC parsed-field equality gate**; семантика самого parsed field ещё не установлена.
- [x] Отдельное поле `0x20014E98` не участвует в callback comparison; его read `0x08050B8C` относится к другому пути.
- [ ] Продолжить mapping полей token array для GGA/RMC handlers, чтобы понять, что именно сравнивается; не называть это временем до доказательства.
- Firmware HEX не изменялся.


## Первый bulk-copy scan и исправление constant-provenance — run №219/220 (2026-12-16)

- [x] Run №219 / ID `49718652956`, commit `fb18d91084f487f91a1ca1c79581a07c5c8db446`, job `153156571223`, artifact `16963155214`, SHA256 `a6fee351a3ffba1d84a24c2f2d18124bb1a8081d2e5377c870c4295bbdd64bf7`, success.
- [x] Добавлен `firmware-analysis/trace_ndtp_bulk_copy.py`; сканирует direct calls к memcpy `0x08020D78`, memmove `0x08020E02`, zero-fill `0x08020F0A`.
- [x] Предварительный scan не нашёл вызова memcpy/memmove с доказанным source/destination overlap NDTP MSG `0x20015496` или event-object MSG `0x2001E536`. Единственный доказанный copy между двумя адресами event-object range — `0x08032876`, source `0x2001E3C8`, destination `0x2001E3FA`, size `0x32`; он не доходит до MSG.
- [x] Scan показал, что NDTP object clearing происходит через zero-fill helper `0x08020F0A` с длиной `0x679` в `0x0804AF90`; вызов подтверждён caller provenance `0x0804CBB0` с NDTP object. Это очищает весь объект, включая MSG, и не является заполнением ненулевым кодом.
- [ ] Ограничение первого report: линейный register propagation переносил значения через CFG branches/между функциями и выдавал ложные аргументы для части вызовов. Не использовать его таблицу аргументов как доказательство. Скрипт исправлен: reset на branch/return, явные ABI для memset, seeded proven function arguments. Проверить новый run №220.
- [ ] После проверки run220 проследить callback pointer в slot+8, который вызывается из `0x0804373A`; local slot scan не нашёл его stores. Затем расширить проверку dynamic memcpy/DMA/descriptor aliases, которые не материализуют абсолютные адреса в коде.
- Firmware HEX не изменялся.


## Исправленный bulk-copy trace — run №220 (2026-12-16)

- [x] Run №220 / ID `49719340340`, commit `4db804a703825116314069a32654e05dd5022a34`, job `153158801567`, artifact `16962568512`, SHA256 `c25ffb42391ac4e5a30c05dbbf9faf250bdc288b3348e1a30331a79b07f19fd2`, success.
- [x] Исправленный scan с reset register facts на branch/return и seeded function arguments подтвердил один важный NDTP bulk operation: `0x0804AF98` вызывает zero-fill `0x08020F0A` с R0=`0x20014EB8`, R1=`0x679`, fill=0. Диапазон `[0x20014EB8,0x20015591)` включает MSG `0x20015496`; это очистка объекта, не запись ненулевого кода.
- [x] Ни один memcpy/memmove call в run220 не имеет статически доказанного destination overlap с NDTP MSG или source overlap с event-object MSG. Результат ограничен constant-proven pointers и известными seeds; dynamic RAM pointers, DMA descriptors и callback aliases не исключены.
- [x] Run219 preliminary false-positive copy `0x08032876` не воспроизводится в CFG-conservative run220; считать прежнюю запись о copy внутри event object неподтверждённой.
- [ ] Следующий фокус: indirect callback в `0x0804373A`, который загружает function pointer из selected slot+8 (slot bases object+0/+0xC/+0x18; pointer fields object+8/+0x14/+0x20). Установить все writers/initializers этих callback pointer fields и возможные targets. Существующий local slot scan не нашёл stores; подтвердить, остаются ли они нулевыми после `0x0804AF98` и init path.
- [ ] Затем проследить возможные dynamic pointer/DMA/descriptor writes к NDTP+0x5DE. NMEA event path пишет в другой object `0x2001DF58+0x5DE`; прямого copy этого байта в NDTP MSG пока не найдено.
- Firmware HEX не изменялся.


## Runtime-selected slot callbacks в NDTP task handler (2026-12-16)

- [x] Run №221 / ID `49719926166`, commit `915a5f558c71244851557945803f5d68765af69f`, artifact `16962833611`, success: расширенные seeds в slot scan всё ещё не проходили все CFG branches. Его вывод "callback slot writes none" неполон.
- [x] Полное дизассемблирование `0x08043710` выявило branch-specific stores в selected slot+8:
  - `0x080437A4`: clear callback pointer = 0;
  - `0x08043814`: install Thumb pointer `0x0803DF0F` -> code `0x0803DF0E`;
  - `0x0804383C`: install `0x08036589` -> code `0x08036588`;
  - `0x08043860`: install `0x0803DE8F` -> code `0x0803DE8E`.
  Slot base is selected from object+0x0/+0xC/+0x18; callback pointer fields are object+0x8/+0x14/+0x20. Pointer is invoked at `0x0804373A` with R0=NDTP object.
- [x] Тела всех трёх runtime callback targets проверены:
  - `0x0803DF0E` and `0x0803DE8E` update slot status and per-index counters at object+0x5EC/+0x5F6/+0x5F8; do not write MSG +0x5DE.
  - `0x08036588` checks slot state and returns boolean; no MSG write.
- [x] Следовательно, известные runtime-selected slot callbacks также исключены как direct MSG writers. Script `trace_ndtp_slot_callback.py` дополнен явными CFG-resolved stores; candidate callee script дополнен тремя targets.
- [x] Run №222 / ID `49719954761`, commit `5a746e5d8279dd8238af85c50b5dda8f2a8e6534`, artifact `16963428577`, success: расширенный candidate report содержит `0x0804E2F0`, `0x08043710`, `0x0804B08C`, `0x0804E714`, `0x08034004`; в видимых телах MSG writer не найден.
- [ ] Следующий главный приоритет — 60 modem-response handlers, вызываемых parser `0x0804AFC0`. Run №223 расширяет анализ их CFG, TBB/TBH и static Flash table indirect calls до depth5.
- Firmware HEX не изменялся.


## Дополнительные callbacks из modem response handler index 7

- [x] Handler table entry index 7 указывает на `0x0804B182`. Он получает NDTP object в R0, сохраняет его в R4 и при соответствующем config/state устанавливает:
  - object+0x5C0 = Thumb pointer `0x0804B1FD` -> callback `0x0804B1FC`;
  - object+0x5B8 = Thumb pointer `0x0804491D` -> callback `0x0804491C`.
  Эти callbacks не входят в четыре +0x08 descriptor-table targets, поэтому их нужно рассматривать отдельно.
- [x] `0x0804B1FC` проверен: работает со строковым буфером object+0x66, вызывает `0x0804B400`, bounded formatter `0x08020630` и `0x08053AB0`; direct writes MSG +0x5DE нет. `0x08053AB0` проверен: валидирует checksum/строку object+0x66, обновляет object+0x6E и global state; MSG не пишет.
- [x] `0x0804491C` проверен как binary-frame callback, вызываемый parser с R0=object, R1=buffer `0x200140B0`, R2=length. Он формирует указатели на per-channel fields object+0x5F0..+0x606 и вызывает CRC/validation/state helpers; прямой диапазон MSG +0x5DE не затрагивает.
- [x] Вспомогательные функции, проверенные по этому пути: `0x0804BC86` работает с global buffers `0x20000AAC/0x200148C0`; `0x0804A07C` выбирает global descriptor в `0x20002C70`; `0x08053810` пишет object+0x661 и global state. Прямой MSG writer не найден.
- [ ] Command-handler trace обновлён с полным сохранённым parser context (R4=NDTP object, R5=stream, R7=buffer, R8/R9=Flash tables, R11=handler index) и explicit callbacks `0x0804491C`/`0x0804B1FC`; проверить run №227. Это исправляет прежний анализ, который seed-ил только R0 и мог пропустить interior callback entries.
- Firmware HEX не изменялся.


## Исправление CFG call fallthrough в modem-handler trace

- [x] Run №227 / ID `49721116498`, commit `07345f5c876dbf4588e3647a6395f739fc7cf794`, job `153164656122`, завершился успешно. Report: 46 handlers, 7 object stores, 0 MSG hits.
- [x] При ручной сверке handler index 7 (`0x0804B182`) обнаружено, что run227 trace не дошёл до stores после первого BL: helper `successors()` трактовал BL как безусловный jump и не продолжал caller CFG на return address. Поэтому отсутствие stores +0x5B8/+0x5C0 в run227 нельзя считать доказательством.
- [x] Исправлено: `successors()` теперь для CS_GRP_CALL возвращает fallthrough PC; callee по-прежнему исследуется отдельным рекурсивным walk. Commit `7cf3766b227fd86961e22dc66d329c03a57cc703`.
- [ ] Проверить run №228: должны быть найдены branch-specific stores handler `0x0804B182` в object+0x5B8/+0x5C0 и продолжен полный caller CFG после helper calls. Только после этого принимать выводы о 60 handlers.


## Global stream-context callback table и дополнительные NDTP callback setters

- [x] В `0x0804AFC0` callback slot читается не из NDTP object+0x5B8, а из отдельного stream-context `R7=0x200140B0`, поле `0x20014668` (R7+0x5B8). Callback вызывается с R0=NDTP object, R1=stream context.
- [x] Найдены setters глобального stream-context callback:
  - `0x0804217E` -> `0x08048D09` (target `0x08048D08`);
  - `0x08049CC4` -> `0x08048D1F` (target `0x08048D1E`);
  - `0x0804B5E2` -> `0x0802E6E1` (target `0x0802E6E0`);
  - `0x0804B642` -> `0x0802E6ED` (target `0x0802E6EC`).
- [x] Все четыре targets проверены: `0x08048D08` работает с global context через `0x0802D160`; `0x08048D1E` обновляет global state `0x20014E4E`; `0x0802E6E0` пишет object+0x6D0; `0x0802E6EC` пишет в stream buffer и object+0x6D0. Ни один не пишет NDTP MSG +0x5DE.
- [x] Исправление интерпретации: stores `0x0804217E/0x08049CC4/0x0804B5E2/0x0804B642` к +0x5B8 относятся к global stream context `0x200140B0`, а не NDTP object. NDTP object+0x5B8, куда handler `0x0804B182` может записать `0x0804491C`, не имеет найденного reader в проверенных XREFs; не считать этот callback доказанно вызываемым.
- [x] Другие NDTP object+0x5C0 callback setters: `0x0804B182` -> `0x0804B1FC`; `0x08053A88` -> `0x08053AB0`; `0x0804E714` -> четыре descriptor-table targets. Все проверенные targets не пишут MSG.
- [ ] Проверить CFG-corrected modem-handler trace run №228 и расширенный callback report run №229.

## Поправка к ранней NMEA/selector гипотезе

- Раннее описание, что `0x0803EBF0` пишет selector непосредственно в NDTP MSG, superseded.
- Фактический base, материализуемый в event handler: `0x2001DF58`; его store в `0x0803F04C` пишет `0x2001DF58+0x5DE = 0x2001E536`.
- NDTP builder использует отдельный object `0x20014EB8` и читает `0x20014EB8+0x5DE = 0x20015496`. Это разные объекты; запись event handler не заполняет NDTP MSG.
- Прямого byte-copy из event MSG `0x2001E536` в NDTP MSG `0x20015496` пока не найдено. Не считать старую NMEA гипотезу подтверждённым writer NDTP MSG.


## CFG-corrected modem response handler trace — run №228

- [x] Run №228 / ID `49721613683`, commit `7cf3766b227fd86961e22dc66d329c03a57cc703`, job `153166281462`, artifact `16964725589`, SHA256 `5d640084c2da70b959cb12397a21718be0dba88a4b4bd599e621bbefbd5fdad9`, success.
- [x] Handler trace covered 46 unique targets from 60 entries, recursive depth5, conditional branches, TBB/TBH and static Flash table loads. No proven store overlaps NDTP MSG +0x5DE.
- [x] Found NDTP object+0x5C0 callback writes: `0x0804B168` clear, `0x0804B1E6` installs `0x0804B1FC`, `0x08053AA8` installs `0x08053AB0`; descriptor setter `0x0804E7E4` also installs one of four known callbacks. All targets inspected, none writes MSG.
- [ ] Manual CFG comparison found one remaining branch gap: store `0x0804B1F4` sets object+0x5B8 to `0x0804491D` on the alternate branch from `0x0804B1D2`. The current branch walker missed this unconditional B target. Script updated to follow Thumb B/Bcc/CBZ/CBNZ by mnemonic, not only Capstone group membership. New run №230 pending.
- Firmware HEX не изменялся.


## Дополнительные state-machine helpers из seeded call inventory

- [x] `0x080432E4` (caller `0x0804D224`, R0=NDTP object) читает object+0x6B4 и global `0x20013C78`, формирует диагностическую строку через `0x0804E800`; stores в MSG нет.
- [x] `0x08042416` (caller `0x0804D1A8`, object pointer в R1) фактически читает global flag `0x20017A53`, инвертирует bit0 и возвращает; object pointer не используется. Следующий entry `0x08042426` — отдельная функция, меняющая object+0x604/+0x660, не MSG.
- [x] `0x0804A7AA` читает object+0x6B4, ограничивает индекс и возвращает function pointer из Flash table `0x0805BAD4`; stores отсутствуют.
- [x] `0x08055CD2` (caller `0x08055E44`) вычисляет per-index record `base + ((index&0x7F)*0x1C)` и пишет только offsets +0xD8/+0xDC/+0xE0/+0xE8; MSG +0x5DE не затрагивает.
- [x] В `0x0804D190` owner state machine прослежены TBH state paths; они меняют +0x5BA/+0x5BC, counters и global continuation pointer, не MSG. Callback index dispatch через `0x0804A7AA` также не writer.


## NDTP modem-command handler recursive object-write trace — run №228 (2026-12-16)

- Actions run #228 / ID `49721613683`, commit `7cf3766b227fd86961e22dc66d329c03a57cc703`, completed `success`; artifact ID `16964725589`, SHA256 `5d640084c2da70b959cb12397a21718be0dba88a4b4bd599e621bbefbd5fdad9`.
- Новый отчёт `ndtp-command-handler-trace.md` проследил 60 записей dispatch table (46 уникальных handler targets), CFG ветвления/TBB/TBH и direct/static-table callees до глубины 5, с seed R0=R4=NDTP object `0x20014EB8`.
- В результатах есть object/interior-pointer writes, но ни одна из них не пересекает MSG byte `0x20015496` (+0x5DE). Явный раздел отчёта: `No proven object-alias store overlaps MSG in this scan.`
- Проверенные handler paths обновляют другие поля: COPS handler `0x08043348` — +0x188/+0x18C; CFTPS/IP handlers — +0x5BA/+0x5BC/+0x5C9/+0x6BE/+0x6BF/+0x6C0/+0x6C5 и другие; callback registration handlers `0x0804AFC0`/`0x0804B182` — +0x5C0/+0x5C4/+0x5C6 и связанные owner/context поля. MSG не затронут в доказанных путях.
- Отчёт выявляет calls в generic helper `0x08020FEA` с destination object+0x18C (COPS path), что подтверждает способность анализа вычислять фактический destination для bounded copy/set helper.
- Ограничения: глубина вызовов 5, step/window bounds; mutable-RAM callback pointers, DMA descriptors и произвольные indirect aliases не разрешены. Это не исчерпывающий анализ всех firmware paths и не runtime evidence.
- Firmware HEX не изменялся. Следующий шаг — дождаться run №229 (расширенный список candidate callees) и №230 (helper CFG для state machine, включая `0x0804E800`, `0x0804B36C`, `0x08043710`), затем расширить поиск на transport/descriptor data path и оставшиеся indirect callbacks.


## Полное закрытие global continuation pointer 0x200160D0

- [x] Дополнительно проверена state-machine функция `0x0804D190`, которая тоже использует `0x200160D0` и indirect `MOV PC,R0`.
- [x] Все decoded literal-pool targets по адресам `0x0804E62C..0x0804E6CC` (включая `0x0804D94C`, `0x0804D934`, `0x0804D908`, `0x0804D8DC`, `0x0804D8C8`, `0x0804D8BC`, `0x0804D890`, `0x0804DCB0`, `0x0804D800`, `0x0804DF5A`, `0x0804D6B8`, `0x0804D692`, `0x0804D5FE`, `0x0804DCCE`, `0x0804D5A2`, `0x0804D9BC`, `0x0804D562`, `0x0804D982`, `0x0804D4AC`, `0x0804D472`, `0x0804DF0E`, `0x0804E5F8`, `0x0804E5D4`, `0x0804DA4C`, `0x0804DA6A`, `0x0804DA0C`) указывают на continuation labels внутри самой state-machine области `0x0804D190..0x0804E626`.
- [x] В сочетании с ранее проверенными значениями `0x0804E736` и `0x0804E7AE` это подтверждает: `0x200160D0` — coroutine/continuation dispatch pointer для внутренних labels, не внешний callback target. Гипотезу о внешнем MSG writer через этот global pointer закрыть.


## Global stream callback callee trace — run №229

- [x] Run №229 / ID `49721969354`, commit `8e7f7c2e76665cc0024e90fb77073cb72b0b2d39`, job `153167442616`, artifact `16964842377`, SHA256 `6f62ca1849d8b682645ad6614042df56b8381c61b8256b411628b19758fe218b`, success.
- [x] Candidate report включил четыре callback targets global stream context: `0x08048D08`, `0x08048D1E`, `0x0802E6E0`, `0x0802E6EC`, а также helper `0x0802D160`. Их effects совпадают с ручной проверкой: global context/stream buffer/object+0x6D0; MSG +0x5DE не затрагивается.
- [x] Ветка global stream callback не является источником NDTP MSG.


## Найден действительный writer NDTP MSG — run №230 (2026-12-16)

- Actions run #230 / ID `49722105907`, commit `717f24afacaf18cc8a699cbe160209747ca42917`, завершился `success`; artifact ID `16964118421`, SHA256 `63a3df8291ab90871ebf57aa479f4660201880eec376fa5489df42c358aa02ca`.
- **Критическое исправление прежнего вывода:** `0x0803F04C` — реальный writer NDTP MSG. Перед store R8 переопределяется в `0x20014EB8` (MOVW в `0x0803EE80`, MOVT в `0x0803EE94`); R8 далее не меняется до store. Поэтому `STRB.W R0,[R8,#0x5DE]` записывает именно `0x20015496`. Прежняя интерпретация этого store как записи в отдельный объект `0x2001DF58` была ошибочной из-за пропуска последующего переопределения R8.
- Путь условный: `0x0803F018` читает selector `0x20014960`, `0x0803F01A` сравнивает с `0x1C` (28), `0x0803F01C` уходит мимо writer при значении >28. При значении 0..28 store выполняется, после чего увеличивается NDTP object+0x658.
- CFG/provenance writer: `0x0803EBF0` в начале имеет context `0x2001DF58`, но в reachable CFG перед writer переопределяет R8 на NDTP base `0x20014EB8`; builder `0x08034032` читает этот же байт `[R5+0x5DE]`.
- Selector XREF подтверждает 7 static writers в `0x20014960`: `0x0802C80E` пишет 30 (0x1E) при ненулевом `0x20017A68` и `NDTP+0x5BA <= 1`; `0x0802C83A` пишет 7 при `0x20013E6E == 1`; `0x0803EB5A` пишет 7 после вызова `0x0804A14C`; `0x0803EF6E` пишет 31 (0x1F), если event flag `0x2001EFD1 == 1`; `0x0803F06E` очищает selector в 0; `0x0803F74E` также пишет 0; `0x0805323E` копирует selector `0x20002C51`.
- Следовательно, sentinel values 30/31 намеренно исключаются проверкой `<=28`; это объясняет, почему на соответствующих ветках MSG не обновляется. Пока не доказано, какая из ветвей/последних записей выполняется в конкретном runtime-сценарии.
- Event flag `0x2001EFD1` имеет setter `0x0803BF10` (пишет 1), а event routine сбрасывает его в `0x0803EF68`; при чтении flag=1 routine записывает selector=31 в `0x0803EF6E`. Это сильный кандидат на sentinel path, требует caller/condition trace.
- Дополнительно CFG-разбор NDTP task slot handler `0x08043710` установил три callback targets в slot+8: `0x0803DF0E`, `0x08036588`, `0x0803DE8E`. Их исследованные тела обновляют только object+0x5EC/+0x5F6/+0x5F8 или проверяют slot state; MSG +0x5DE не затрагивают.
- Firmware HEX не изменялся. Это статическое доказательство writer и guard, но не доказательство конкретного runtime selector value.
- Следующий шаг: восстановить callsites/conditions для всех writers `0x20014960`, в первую очередь caller `0x0803BF10` (кто поднимает EFD1), ветви `0x0802C7D4` (sentinel 30), и `0x08053224`/descriptor table `0x0805C624..` (копирование `0x20002C51`). Затем проследить порядок вызовов до builder `0x08034004` и определить последнее значение selector перед `0x0803F018`.


## Вероятный sentinel-30 trigger из NDTP RECEIVE callback (2026-12-16)

- Source HEX `firmware-analysis/ASN_GD32F450_rev95_2026-11-09.hex` SHA/blob `e2ce9dd8e25b988de13b192ebab1deef4f18d7e5`: dispatch arrays `NAMES=0x0805D9EC`, `HANDLERS=0x0805DADC`, `COUNT=60`; entry 7 string `RECEIVE` -> Thumb handler pointer `0x0804B183` (entry `0x0804B182`). Entry 8 is `STATE` -> `0x0804B3D7` (entry `0x0804B3D6`).
- `0x0804B182` receives R0=NDTP object and stores parser state to object+0x5C4/+0x5C6. In branch where parsed index !=2 or global mode byte `0x20013E6F < 2`, it stores callback pointer `0x0804B1FD` into NDTP object+0x5C0 at `0x0804B1E6`. The alternate branch overwrites R4 with global context `0x200140B0` and stores `0x0804EC41` into global context+0x5B8 at `0x0804B1F4`; do not confuse this global callback with NDTP+0x5C0.
- NDTP callback callsite `0x0804B08C` loads object+0x5C0 and BLXes it with R0=`0x20014EB8`. Candidate callback `0x0804B1FC` reads response buffer at object+0x13C. At `0x0804B2BC..0x0804B2CE`, it tests byte [object+0x13D] against ASCII `'1'` and writes the result (1 iff equal) to global flag `0x20017A68`.
- Sentinel consumer `0x0802C7D4`: after its service/availability checks, if `0x20017A68 != 0` and NDTP object+0x5BA <= 1, it clears the flag and writes selector 30 to `0x20014960` at `0x0802C80E`. If flag=0 and global mode `0x20013E6E == 1`, it instead writes selector 7 at `0x0802C83A`; mode 2 takes a separate descriptor-dispatch path.
- `STATE` handler `0x0804B3D6` can set NDTP object+0x5BA to 1 at `0x0804B3CC` when its three status probes find no active match and global byte `0x20013C96` is nonzero. This satisfies the sentinel consumer's <=1 guard.
- This forms a concrete *possible* suppressor chain: RECEIVE handler -> callback `0x0804B1FC` sees second response byte `'1'` -> sets `0x20017A68`; STATE handler may set object+0x5BA=1; sentinel task `0x0802C7D4` consumes flag and selects 30; event routine `0x0803F018` rejects 30 (>28), so actual MSG store `0x0803F04C` is skipped. This is statically grounded as a set of edges/conditions, but ordering and occurrence on the user's runtime scenario are not yet proven.
- The other global callback `0x0804EC40` is associated with global context+0x5B8 and may clear `0x20017A68` at `0x0804EE8A`; it is not the NDTP object callback target. The recursive callback trace is being extended with stack-local alias tracking and watched-global stores to verify this separation.
- Actions run #238/#239/#240/#241 exposed scanner issues (stack alias and Capstone SKIPDATA handling); fixes are committed, and run #242 is currently testing the combined global-selector trace. These are analysis-tool failures, not firmware build failures.
- **HEX не изменялся.** Следующий шаг — получить успешный run #242, прочитать global-store/call-path report, затем установить, откуда и как часто вызывается sentinel consumer `0x0802C7D4`, и восстановить порядок RECEIVE/STATE/event/builder. Не менять guard и не патчить HEX до runtime confirmation.


## NDTP state-machine gate before MSG writer (2026-12-16)

- Run #242 / ID `49724748762`, commit `ecae8a142abbe30fc0c4f59b7d63e4577b1c036b`, success; artifact ID `16965154921`. Extended command-handler trace confirms global stores: `0x0804B2CE` sets `0x20017A68` through RECEIVE callback `0x0804B1FC`; `0x0804EE8A` clears it through separate global callback `0x0804EC40`; sentinel consumer `0x0802C7D4` can set selector 30 at `0x0802C80E`.
- The global state dispatcher uses `0x200160D0`: `0x0804E714` loads it and, when nonzero, executes `MOV PC,R0`; 22 state-entry addresses are in literal table `0x0804DF74..`. State entries store their own entry address through R10/SL back to the global dispatch pointer. This is the actual state-machine dispatch path; do not reduce it to a mere callback-registration lock.
- State transition gate at `0x0804D190`: if NDTP+0x5BA==1, helper `0x08042416` returns 1 only when global byte `0x20017A53 == 0`; then state advances 1->2 at `0x0804D1B0`. If NDTP+0x5BA==3, state advances 3->4 at `0x0804D1D0`. Both transitions clear global dispatch pointer `0x200160D0` to restart state dispatch.
- State entry `0x0804D472` sets NDTP+0x5BA=4 at `0x0804D4A2` only if helper `0x0802DB0A` returns 0 (it returns byte `0x2002614D`), global halfword `0x2001F12C != 0`, NDTP+0x65 != 0, and current NDTP+0x5BA == 0. If gates fail, the alternate path may clear +0x5BA at `0x0804D4EA` or `0x0804DED2`.
- NDTP event routine checks +0x5BA at `0x0803EAFE`; if zero, it branches to `0x0803EB4C`, sets selector 7 and returns before MSG store `0x0803F04C`. Thus an object stuck at +0x5BA=0 is sufficient to explain an untouched MSG field even though selector 7 is assigned.
- The sentinel-30 path is a separate suppressor when +0x5BA<=1 and RECEIVE callback has set `0x20017A68`; it can suppress MSG when state is 1. The sentinel-31 path remains possible through EFD1 callback task registration.
- Run #243 failed only in the analysis script's new indirect-call report (missing local register-name helper); fixed in commit `1d4da924e1961840ef28d9c83cce05d5d78168c7`. Run #244 tests expanded XREFs for state gates `0x20017A53`, `0x2002614D`, `0x2001F12C`, `0x20013C96`, `0x20013C8D`, `0x20013F20/21/25`.
- **HEX не изменялся.** Следующий шаг: read run #244 XREFs to find writers of state readiness gates and task callback invocation sites; then trace whether state pointer enters D472/D190 paths and which branch leaves +0x5BA at 0/1.


## Error-response handlers that force NDTP state back to zero

- В command dispatch table `NAMES=0x0805D9EC`, `HANDLERS=0x0805DADC` source HEX maps four responses to handler `0x0804AFB4` (Thumb pointer `0x0804AFB5`): indices 19 `NO DIALTONE`, 20 `NO ANSWER`, 21 `BUSY`, 22 `NO CARRIER`.
- Handler body at `0x0804AFB4`: `mov r1,r0; movs r2,#0; movs r0,#1; strb r2,[r1,#0x5BA]; bx lr`. It unconditionally clears NDTP+0x5BA to 0 and returns success.
- Event routine `0x0803EAFE` branches to `0x0803EB4C` when NDTP+0x5BA==0, sets selector 7 and returns before MSG store `0x0803F04C`. Therefore any of these four modem error responses is a concrete path that forces MSG writer to be bypassed.
- This is not yet asserted as the user's actual runtime cause; need correlate the modem response observed on the device. It is, however, a fully resolved static causal path from a named response handler to the empty MSG field.


## Коррекция адресов task callback config и оценка sentinel-31 пути

- Исправление адресов: task callback enable bytes — `0x20014020` и `0x20014021` (base `0x20013C78` + `0x3A8/+0x3A9`), а period/config — `0x20014025` (+0x3AD). Прежние упоминания `0x20013F20/21/25` были ошибочны; не использовать их.
- Инициализатор `0x08058E98` устанавливает R5=0 и затем пишет halfword R5 в `0x20014020` и `0x20014021` на `0x08058F26`; значит, оба enable bytes инициализируются нулём. Нормализатор `0x08042F00` дополнительно сбрасывает значения >=4 в ноль на `0x08042F32/0x08042F40`. Task callback `0x0802C8CC` регистрируется только если bit2 одного из этих байтов установлен; обычная регистрация при начальной конфигурации не подтверждена.
- Trigger byte `0x20013C8D` инициализируется значением 1 в `0x08058EBC`; callback `0x0802C8CC` проверяет именно bit7. По текущему прямому XREF найден только init-store со значением 1, поэтому sentinel-31 path не считать активным без дополнительного runtime/alias evidence.
- Indirect-call pattern `0x08034696` оказался частью timer/global-object handler с R4=`0x200001E0`, а не task table `0x20000354`; прежняя метка «task-table event callback dispatcher» была неверной и исправлена в script.
- Sentinel-30 consumer `0x0802C7D4` пока не имеет доказанного статического caller, TBB/TBH target, raw pointer или MOVW/MOVT materialization. Его тело и флаг setter известны, но reachability remains unproven.
- Основная подтверждённая причина пустого MSG на текущем этапе — NDTP+0x5BA=0: это обнуляется named modem error handlers и timeout/state-machine cleanup; event routine затем возвращается до MSG store. Следующий анализ — все записи NDTP+0x178/+0x5BA/+0x668/+0x65 и значения global gates, чтобы определить, какой reset path срабатывает.


## Уточнение семантики global halfword 0x2001F12C

- Ранее поле `0x2001F12C` называлось «global state gate». Это слишком упрощённо: по store sites `0x0804CC0C/CC42/CC6A` и другим state paths в него записываются значения 50, 100, 10, 1 и значения из регистров. Корректнее считать его global state timer/counter, а не boolean.
- State target `0x0804D472` проверяет, что `0x2001F12C != 0`, прежде чем выставить NDTP+0x5BA=4; state target `0x0804D75A` при истёкшем/нулевом timer и NDTP+0x65 != 9 выставляет NDTP+0x178=0xFF, после чего task path `0x0804D000` сбрасывает +0x5BA в 0. Нужно отдельно найти decrement/expiry path timer; до этого называть поле timer/counter, не утверждать точный период.
- RING handler `0x0804B374` перед установкой +0x5BA=1 проверяет три глобальных status bytes `0x20013F78`, `0x20013F88`, `0x20013F98`; если хотя бы один удовлетворяет `(value & 0xFE)==2`, установка state1 пропускается. Добавлены XREF targets для всех трёх.
- Добавлены XREF targets для task table `0x20000354` и callback fields `0x20000440/0x2000044C/0x2000045C/0x20000468`, чтобы проверить, читаются ли зарегистрированные callbacks `0x0802C8CC`.


## Configuration key `ic` controls RING activation

- Config key table at `0x0805DD68/0x0805DD6C` contains string pointer `0x080606D3` (`"ic"`) and handler pointer `0x08041A95`.
- Handler body `0x08041A94` calls parser `0x08020B14`; if parsed value is 0..2, stores it to global byte `0x20013C96` at `0x08041AA8`.
- Startup initializer `0x08058EE0` writes 1 to `0x20013C96`; config parsing can later replace it with 0, 1 or 2.
- RING handler `0x0804B374` requires `0x20013C96 != 0` before setting NDTP+0x5BA=1. Therefore config `ic=0` is a concrete path that prevents RING from activating the NDTP state; the event routine then sees +0x5BA=0 and exits before MSG store.
- RING handler also checks global status bytes `0x20013F78/0x20013F88/0x20013F98`; if any has `(value & 0xFE)==2`, it suppresses the state1 transition. Their writers are being traced separately.


## Подтверждён timeout reset через NDTP+0x178

- В state-machine block `0x0804D960` читается signed halfword `0x2001F12C`. Если значение положительное, выполняется wait/переход в другой state path; если значение <=0, код увеличивает NDTP byte `+0x178` на 1.
- Task path `0x0804D000` проверяет `NDTP+0x178 > 9`; при превышении, если +0x5BA ещё ненулевой, выполняет cleanup calls и записывает `NDTP+0x5BA=0` в `0x0804D034`.
- Несколько state entries перезапускают global timer/counter `0x2001F12C` значениями 10, 30, 50, 100, 200, 900 и 1800; например `0x0804CD78=200`, `0x0804CD9A=50`, `0x0804CEDC=100`, `0x0804D052=100`, `0x0804D55C=30`, `0x0804D57C=100`, `0x0804D980=10`, `0x0804DA0A=900`, `0x0804E51A=30`, `0x0804E61A=1800`. Это подтверждает timer/counter semantics; точная единица времени и decrementer пока не установлены.
- Дополнительные state paths выставляют `NDTP+0x178=0xFF` (например `0x0804D77E`, `0x0804D2DE`), что гарантированно удовлетворяет условию >9 на следующем task pass.
- Следствие: даже без явного modem error response, истечение state timer может привести к +0x5BA=0, после чего event routine пропускает MSG writer. Это вторая конкретная причинная ветка наряду с named error handlers.


## RING guard and optional task-callback XREF results — run №251

- Run #251 / ID `49728922255`, commit `8a7499cabc3d557deb0190628ac3e128f24cb019`, success; artifact ID `16966464170`, SHA256 `4249854fe996776de310eaf514bcaab7f9b1b7566fdadbb06e18e237dbb5cdf7`.
- RING guard bytes `0x20013F78`, `0x20013F88`, `0x20013F98`: direct constant-proven scan found reads at `0x0804B38C` and `0x080461A2/0x080461A6/0x080461B0`, but zero writes. Their runtime values/writers remain unknown (possible indirect/owner/DMA path).
- Task table `0x20000354`: callback fields for slot 8/9 are written at `0x08031808` (slot8 event callback `+0xF8 = 0x2000044C`) and `0x0803181C` (slot9 event callback `+0x114 = 0x20000468`). No constant-proven reads of these fields or periodic callback fields `0x20000440/0x2000045C` were found. Scheduler reads periodic callback pointers via dynamic entry pointer at `0x0803183E`, but event callback invocation is not established.
- Together with the zero-initialized enable bytes `0x20014020/21`, this keeps optional callback `0x0802C8CC` / sentinel-31 path low priority; no evidence that it is registered or called in default configuration.


## Подтверждён Caller-ID whitelist path: `CLIP` → NDTP state

- Command/response table: handler pointer `0x08042745` at `0x0805DB6C` corresponds to name pointer at `0x0805DA7C` → string `"CLIP"` (index 36). Function entry is `0x08042744`.
- `CLIP` handler normalizes incoming caller-ID from NDTP buffer `object+0x138` via `0x080502CC`, then iterates 3 phone records at global base `0x20013C78 + 0x300 + i*0x10`.
- Record layout: status byte `pst[i]` at `0x20013F78 + i*0x10`; phone string `pnum[i]` at status address +1. A record is active when `(pst & 0xFE)==2`, i.e. status 2 or 3. For each active record, handler compares incoming caller-ID with stored pnum string using `0x08020CE2` over 15 bytes.
- On a match, if global `ic` flag `0x20013C96 != 0`, handler writes global timer `0x2001F170=100` and sets NDTP+0x5BA=1 if it was zero. If there is no active record match, it returns without activating state.
- Config parser table at `0x0805DCB0/0x0805DCB8`: `pnum%d` → handler `0x0805020F`; `pst%d` → handler `0x0805028B`. Both accept index 0..2. pnum length max 14; pst value must be 0..3. Values are persisted via flash-program helper `0x0802BDA4`.
- Config section name is `"phones"` at `0x080609CA`; format string `0x080600D8` serializes three `pst%d`/`pnum%d` pairs.
- RING handler `0x0804B374` is the complementary path: if none of the three pst records is active and `ic != 0`, it sets NDTP+0x5BA=1 for an unrestricted RING. If any pst record is active, it deliberately suppresses generic RING activation and relies on CLIP match.
- Therefore active `pst0..2` plus nonmatching incoming `pnum0..2` leaves +0x5BA=0; event routine then exits before MSG write. This is a fully traced, configuration-dependent cause of empty MSG. Verify `[phones]`, `pst0..2`, `pnum0..2`, and `ic` on the device before considering any firmware patch.


### Формат pnum и точное сравнение Caller ID

- Входящий CLIP нормализуется helper `0x080502CC`: пропускаются пробелы/кавычки, при отсутствии leading `+` он добавляется.
- Config handler `pnum%d` (`0x0805020E`) копирует сохранённое значение через `0x08020C48` (обычный string copy), без такой нормализации.
- Сравнение в CLIP handler выполняется helper `0x08020CE2` на 15 байтах. Поэтому pnum должен совпадать с нормализованной строкой CLIP, включая leading `+`; номер без `+` в конфиге может не совпасть с тем же номером во входящем CLIP.


## Исправление атрибуции STATE/RING handler

- Исправить историческую запись выше: `0x0804B3CC` — это store `NDTP+0x5BA=1` внутри **RING handler `0x0804B374`**, а не внутри STATE handler.
- STATE handler `0x0804B3D6` обновляет `NDTP+0x5BC`; он не устанавливает `+0x5BA=1`. RING handler устанавливает state1 только при `ic != 0` и при отсутствии активных pst records; при активном whitelist активация выполняется только CLIP handler при совпадении pnum.
- Следовательно, ранее записанная sentinel chain должна читаться так: RECEIVE callback `0x0804B1FC` может поставить `0x20017A68`; RING handler `0x0804B374` (или CLIP handler `0x08042744`) активирует +0x5BA=1; потенциальный consumer `0x0802C7D4` мог бы выбрать selector30, но его reachability и runtime ordering остаются недоказанными. Не использовать STATE handler как источник +0x5BA.
- XREF label для `0x20013C96` переименован из «STATE handler activation flag» в точное «ic config enable flag».


## State-field store provenance run №253

- Run #253 / ID `49729858555`, commit `4e074e20cdfdb78a3abb8050cc8f9ba978de75d0`, success; artifact ID `16968530655`, SHA256 `683f8cc05fd84dcbd09425b880335d8a6cc6310c8ba48e305018407d531327a8`.
- Expanded seeded store trace confirms effective NDTP addresses:
  - `0x080427BC`: CLIP/caller-ID match path writes `+0x5BA=1`.
  - `0x0804B3CC`: RING path writes `+0x5BA=1`.
  - `0x0804AFBA`: modem error handler family writes `+0x5BA=0`.
  - `0x0804CBAA`: MISSED_CALL writes `+0x5BA=0`.
  - `0x0804D034`: timeout task path writes `+0x5BA=0`.
  - `0x0804D2C0` and `0x0804D4EA`: state-machine reset paths write `+0x5BA=0`.
  - `0x0804D4A2`: state-machine path writes `+0x5BA=4` (source immediate confirmed in instruction window; exact-store seed register annotation corrected in following commit).
  - `0x0804D2DE` and `0x0804D77E`: write `+0x178=0xFF`, forcing the >9 timeout condition.
- No computed store overlapping actual MSG `0x20015496` was found. Report explicitly retains limitation for generic memcpy/memset, DMA and indirect aliases.
- Firmware HEX was not modified.


### Уточнение по writers phone slots после run №251

- В run №251 constant-proven XREF не нашёл stores в `0x20013F78/88/98`, потому что записи используют динамический индекс `i*0x10`; это не отсутствие writer.
- Реальные config writers подтверждены: `pst%d` handler `0x0805028A` пишет status byte в `0x20013C78 + 0x300 + i*0x10`; `pnum%d` handler `0x0805020E` копирует номер в соседнее поле `+1`. Оба ограничивают индекс диапазоном 0..2 и сохраняют изменения через external-storage writer `0x0802BDA4`.
- Следовательно, runtime values RING guard records задаются секцией `[phones]`, а не неизвестным DMA writer; прежняя формулировка о неизвестном writer superseded.


### Уточнение по helper `0x0802BDA4`

- Ранее helper `0x0802BDA4` назывался «flash-program helper». Это слишком конкретно: тело переключает GPIOE-регистры по base `0x40021000` и использует state buffer `0x20002EF8`; по текущему коду корректнее называть его persistent external-storage writer (вероятно bit-banged serial NVM), не утверждая тип микросхемы без отдельного анализа.
- Вызовы из `pnum%d`/`pst%d` передают storage offset в R0, source pointer в R1 и length в R2; это подтверждает сохранение параметров во внешнее энергонезависимое хранилище.


- Дополнительный крайний случай: `pnum%d` допускает пустую строку (ограничение только сверху — длина не более 14). При активном `pst=2/3` пустой pnum не может совпасть ни с одним входящим CLIP, поэтому такая активная запись фактически блокирует все номера, кроме совпадений по другим активным слотам.


## Дополнительная проверка indirect callbacks и activation gates — run №258 / подготовка №259 (2026-12-16)

- [x] Run №258 / ID `49815562362`, commit `03461b50be15e6a973299b6bdd80b618b1ba2d5a`, conclusion `success`; artifact ID `17007882424`, SHA256 `c7ace5a680ba09d8426f342392dad218782744b687d1ca4cd9c6b7a5cf3cb13c`.
- [x] В `trace_ndtp_msg_writers.py` добавлены seeds для main state callbacks `0x08041678/0x08044FBA/0x08044FAA`, task-slot callbacks `0x0803DE8E/0x0803DF0E/0x08036588` и global stream callbacks `0x0802E6E0/0x0802E6EC/0x08048D08/0x08048D1E`. Результат run258: эти дополнительные callback paths не дали store, пересекающего MSG `0x20015496`.
- [x] Run258 подтвердил indirect object callback effects: callbacks `0x0804AC34/0x0804AEFC/0x0804AF54/0x0804AF72` работают с object+0x66 и отдельными буферами; callback `0x0804AF72` пишет в +0x5CA длиной 0x14, последний байт +0x5DD. Main state callbacks меняют +0x178 или выполняют счётчик/проверки; task-slot callbacks обновляют +0x5EC/+0x5F6/+0x5F8. Ни один изученный callback не пишет в +0x5DE.
- [x] Bulk-copy trace подтверждает, что `0x0804AF98` вызывает zero-fill для NDTP object: R0=`0x20014EB8`, длина `0x679`. Диапазон включает MSG +0x5DE, поэтому при инициализации MSG обнуляется; это initializer, а не последующий writer. Других доказанных bulk-copy destination overlaps MSG не найдено.
- [x] Дополнительно разобран sentinel-31 путь: `0x0802C8CC` вызывает setter EFD1 только при установленном bit7 в `0x20013C8D`; startup `0x08058EBC` записывает туда `1` (bit0, bit7=0). Прямой XREF не выявил другого byte writer этого trigger flag. Поэтому sentinel-31 path не подтверждён как активный при стартовом значении; считать его низкоприоритетной гипотезой, пока не найдено изменение bit7 через alias/config.
- [x] При selector=31 event routine вызывает `0x08054236`; эта функция ставит NDTP+0x5BA=3 только если поле было 0. Но selector 31 всё равно блокируется проверкой `selector > 28` до MSG store. Это отдельная ветка от обычного reset +0x5BA=0.
- [x] Уточнена семантика RING gate по телу `0x0804B374`: он считает только записи, у которых `(pst & 0xFE)==2` **и** строка pnum непустая. Если таких записей нет и `ic != 0`, RING устанавливает timer и NDTP+0x5BA=1 (если поле было 0). Если есть хотя бы одна активная непустая запись, generic RING activation подавляется. CLIP handler активирует +0x5BA=1 только при совпадении входящего нормализованного Caller ID с одним из активных pnum и включённом `ic`.
- [x] Следствие для whitelist: активные непустые pst/pnum с несовпадающим входящим CLIP — конкретная статическая причина оставить +0x5BA=0 и пропустить MSG writer. Пустой pnum при активном pst не считается RING handler-ом как активная непустая запись; прежнюю формулировку «пустой pnum блокирует все номера» ограничить только CLIP matching для этого слота, не распространять на generic RING.
- [x] HEX не изменялся.
- [ ] Run №259 / ID `49827019093`, commit `d9593a70b5c8674abe805b8baed09a61e1350910`, queued: в `trace_ndtp_candidate_callees.py` добавлены точные targets `0x08042744` (CLIP), `0x0804B3D6` (STATE), `0x0805020E/0x0805028A` (pnum/pst config handlers), `0x0803EBF0` (event/MSG gate) и `0x08054236` (selector31 state helper). После run проверить CFG/body windows, затем продолжить поиск caller/reachability для `0x0802C7D4` (sentinel30 consumer) и условий записи/сброса +0x5BA.


## Актуализация root-cause отчёта и trace activation handlers (2026-12-16)

- [x] Устаревший `firmware-analysis/msg-empty-root-cause.md` заменён актуальным consolidated report: подтверждённый NDTP writer `0x0803F04C`, правильная provenance R8=NDTP base, условия `+0x5BA` и selector <=28, реальные причины reset, CLIP/RING whitelist chain, нормализация Caller ID и ограничения runtime proof.
- [x] Отчёт отдельно исправляет прежнюю ошибочную sentinel-31 chain: `0x0802C8CC` проверяет bit7 `0x20013C8D`, а startup ставит только bit0; без дополнительного writer/alias считать sentinel31 path активным нельзя.
- [x] Commit отчёта: `887572d75f241bac04e19437d2069664f538cb01`; blob `f9335405cc295a642cdbf42523650393a04ad0a9`; файл перечитан через GitHub и проверен.
- [ ] Run №259 всё ещё queued на момент обновления: `49827019093`, commit `d9593a70b5c8674abe805b8baed09a61e1350910`. Новые callee windows нужны для ручной проверки CLIP, STATE, config handlers, event routine и selector31 helper. Не считать run завершённым.
- [ ] Следующий содержательный шаг после run259: разобрать полные CLIP CFG branches (включая отсутствие match), проследить вызовы `0x0802C7D4` (sentinel30 consumer) и установить, есть ли статический путь его invocation; затем проверить, какой persistent config defaults/restore path формирует `ic/pst/pnum`. Runtime-сценарий без RAM/logs не выбирать как факт.
- HEX не изменялся.


### Reachability caveat for sentinel-30 consumer

- Run258 `dispatch-chain-trace.md` показывает, что у `0x0802C7D4` нет найденного прямого BL/BLX caller и нет raw Thumb pointer `0x0802C7D5` во Flash (`no raw occurrence`). Тело функции действительно содержит запись selector=30, но invocation/reachability не установлены.
- Sentinel30 понизить до низкоприоритетной гипотезы; не считать фактической причиной, пока не найден dynamic RAM callback/descriptor path. Это отличается от доказанных CLIP/RING activation gates и прямых modem-error/timeout reset stores.
- Уточнение добавлено в `firmware-analysis/msg-empty-root-cause.md`, commit `bd07526b99cc5106e4f063f0a4f7b1fdcdecb05b`.


## Результаты run №259 — точные окна activation/config handlers и новый callback candidate (2026-12-16)

- [x] Run №259 / ID `49827019093`, commit `d9593a70b5c8674abe805b8baed09a61e1350910`, job `153524613103` завершился success; artifact `17014860999`, SHA256 `eae3de4794d74c709338aa6aaa0fa4d7c8be86144bedd2084b424fecc931cf9e`.
- [x] Добавлены linear windows CLIP `0x08042744`, STATE `0x0804B3D6`, config handlers `0x0805020E/0x0805028A`, event routine `0x0803EBF0`, selector31 helper `0x08054236`.
- [x] CLIP body подтверждает: нормализует входящий номер через `0x080502CC`, затем проверяет три phone slots. Для каждого требуется `(pst & 0xFE)==2`, непустой pnum, затем сравнение 15 байт с нормализованным CLIP; match branch находится в out-of-line block `0x0804279C` (store +0x5BA обнаружен command-handler CFG на `0x080427BC`). При отсутствии match handler возвращается без установки +0x5BA.
- [x] `pnum%d` handler `0x0805020E`: index 0..2, length <=14, destination `0x20013C78+0x301+i*0x10`; сохраняет строку без нормализации, затем пишет её в persistent storage через `0x0802BDA4`.
- [x] `pst%d` handler `0x0805028A`: index 0..2, status 0..3, destination `0x20013C78+0x300+i*0x10`; сохраняет 0x10-byte record через `0x0802BDA4`.
- [x] `0x0804B3D6` обновляет NDTP+0x5BC по данным response buffer, а не +0x5BA; это не скрытый MSG/state writer.
- [x] Run259 command-handler CFG: 46 unique handler targets, 83 object stores, 295 calls, 0 proven MSG-overlap hits. Но он выявил selector-event flag store `0x0804B2CE` в path, помеченном `0x0804B1FC`; это out-of-line branch target `0x0804B284`, который не виден в линейном окне `0x0804B1FC..0x0804B282`.
- [x] Новый важный callback path: handler `0x0804B182` (table entry 7) может напрямую установить `0x0804B1FD` (= Thumb callback `0x0804B1FC`) в object+0x5C0 по store `0x0804B1E6`. Это отдельный callback target, не входивший в ранее проверенные четыре targets из descriptor tables. `0x0804AFC0` затем вызывает callback через `BLX [R4+0x5C0]` в `0x0804B08C`.
- [ ] Callback `0x0804B1FC` требует CFG review: branch `0x0804B222 -> 0x0804B284` выходит за линейный return window; командный trace связывает эту ветку с записью `0x20017A68` в `0x0804B2CE`. Пока это подтверждённый candidate store path, но точное значение и условия ветки надо разобрать отдельно.
- [ ] Sentinel30 consumer `0x0802C7D4` всё ещё не имеет найденного прямого caller/raw Flash pointer. Однако теперь обнаружен реальный producer global flag `0x20017A68` через callback path; поэтому нельзя окончательно списывать sentinel30 как мёртвый код, пока не проверен dynamic task/callback registration.
- [x] Для следующего CFG прохода обновлены scripts: `trace_dispatch_chain.py` теперь ищет MOVW/MOVT materialization `0x0802C7D4` и `0x0804B1FC`, а также печатает окна `0x0804B182..0x0804B1FC` и `0x0804B1FC..0x0804B2E0`. Commit `d05d0ec995dd1181e8967d13e00fd7de71341697`.
- [x] `trace_ndtp_candidate_calleys.py` дополнен адресами out-of-line block `0x0804B284/0x0804B2CE`. Commit `ebf3f8a7b2bec94b615c0e99d9f99e5f373c3d97`.
- [ ] Runs №262 / ID `49828922056` и №263 / ID `49828950918` queued; прочитать artifacts после завершения и определить, есть ли MOVW/MOVT/PC-literal registration для sentinel30 consumer и точные ветви callback `0x0804B1FC`.
- HEX не изменялся.


### Исправление object provenance для callback 0x0804B1FC и новый global-slot trace

- Важная коррекция к предыдущему разбору: хотя `0x0804B182` входит в modem handler table и получает NDTP object в R0, перед store `0x0804B1E6` он перезаписывает R4 константой `0x200140B0` (`MOVW #0x40B0; MOVT #0x2001`). Поэтому store `STR [R4,#0x5C0]` идёт в `0x20014670`, а **не** в NDTP `0x20015478`. Не объединять эти два объекта.
- Callback `0x0804B1FC` устанавливается в global object slot `0x20014670`; command-handler CFG также показывает out-of-line branch block `0x0804B284...`, store global flag `0x20017A68` в `0x0804B2CE` и read этого флага в `0x0804B334`. Это отдельная global-event цепочка, invocation которой ещё надо доказать.
- `0x0804AFC0` имеет единственный прямой caller `0x0804CBC4`, где R0=NDTP object. Его load `[R4+0x5C0]` относится к NDTP slot `0x20015478`; он не доказывает вызов global slot `0x20014670`.
- При nonzero flag в `0x0804B334` выполняется `BL 0x0804ACAE`; это thunk в descriptor dispatcher `0x08032FD0` с descriptor `0x0805C304`, где +0x14=`0x08032615` (Thumb callback `0x08032614`), +0x18=`0x20002C70`. Нужно проверить callback `0x08032614` на selector/state effects.
- Scripts обновлены: `trace_dispatch_chain.py` включает окна B1FC/B284/B360 и descriptor thunk/callback, commits `d05d0ec995dd1181e8967d13e00fd7de71341697` и `5d4bc1db3b104d6f1ebc67f09f284b4c371a65f2`; `trace_ndtp_candidate_callees.py` добавлен targets B284/B2CE/B334/ACAE/32614, commits `ebf3f8a7b2bec94b615c0e99d9f99e5f373c3d97` и `90c6a95b10ef1ed2ba9c81c0b6abffbdf6e8a2cb`.
- `trace_selector_event_globals.py` теперь дополнительно сканирует global callback slots `0x20014668` (+0x5B8) и `0x20014670` (+0x5C0), commit `0480265ea2739f6db2c5135c0bd4707a8842ac4d`. Результат покажет все constant-proven reads/writes; затем надо сопоставить read sites с dispatch/call sites.
- HEX не изменялся.


### Результат CFG для global callback 0x0804B1FC (run №263)

- Run №263 / ID `49828950918`, commit `ebf3f8a7b2bec94b615c0e99d9f99e5f373c3d97`, job `153531431047` success; artifact `17016080909`, SHA256 `b523ea923713161e0bbec0aeb932cb7962b75ba73837afcca439d0a4a72341ad`.
- CFG out-of-line block `0x0804B284..0x0804B342` подтверждает: callback `0x0804B1FC` читает строку из global object+0x13C; при первом символе `'1'` вызывает `0x0803AEFE`; затем вычисляет флаг по второму символу: `(char[1]=='1')` даёт 1, иначе 0, и пишет его в `0x20017A68` по `0x0804B2CE`.
- После подготовки/копирования строки callback читает этот global flag в `0x0804B334`. При ненулевом значении вызывает `0x0804ACAE`, иначе `0x080536D4`.
- `0x0804ACAE` — tail thunk в descriptor dispatcher `0x08032FD0` с descriptor `0x0805C304`; descriptor содержит +0x14=`0x08032615` (callback `0x08032614`) и +0x18=`0x20002C70`. Функция `0x08032614` пока не разобрана; она может быть частью selector/event chain.
- MOVW/MOVT scan в run263 нашёл materialization callback pointer `0x0804B1FD` в `0x0804B1E2`, но не нашёл materialization `0x0802C7D5`. Это подтверждает установку global callback, но не invocation sentinel30 consumer.
- Важно: `0x0804B1E6` пишет в global slot `0x20014670` (base `0x200140B0` +0x5C0), не в NDTP slot `0x20015478`. Callback `0x0804B1FC` и его flag path не считать прямым NDTP MSG writer.
- Следующий шаг: trace global slot `0x20014670` read/call sites и полностью разобрать `0x08032614`; затем установить, какой selector/state реально ставится descriptor callback и есть ли путь к event routine `0x0803EBF0`.


### Следующая гипотеза: descriptor callback arrays в RAM

- `0x0804B334` при global flag!=0 вызывает `0x0804ACAE`; thunk передаёт descriptor `0x0805C304` в `0x08032FD0`.
- Descriptor +0x18 указывает не на Flash, а на RAM array `0x20002C70`; dispatcher читает четыре function pointers из `0x20002C70..0x20002C7C` и копирует ненулевые в `0x20002C80..0x20002C8C`, затем вызывает callback `0x08032614`.
- Это потенциальный динамический путь, который объясняет отсутствие raw Thumb pointer `0x0802C7D5` во Flash: если функция или промежуточный dispatcher лежит в RAM array, raw Flash pointer scan не обнаружит связь.
- `trace_selector_event_globals.py` расширен XREF-целями для active descriptor pointer `0x20002C0C`, source callback array `0x20002C70..0x20002C7C` и copied callback array `0x20002C80..0x20002C8C`. Commit `5104625c50546c8a97230710fe265016af59f5fe`.
- После Actions run проверить все writers/readers этих восьми pointer slots; отдельно disassemble `0x08032614` и определить, вызывает ли он эти callbacks, меняет ли selector `0x20014960` или запускает `0x0803EBF0`.


### Статусы Actions после global callback/descriptor trace commits (2026-12-16)

- [x] Run №262 / ID `49828922056`, commit `d05d0ec995dd1181e8967d13e00fd7de71341697`, job `153531331214` success; artifact `17013663791`, SHA256 `22c841311be70dbd7371956a32d96b06a8ae7efcfe330bb316e4c99498b2db30`.
- [x] Run №263 / ID `49828950918`, commit `ebf3f8a7b2bec94b615c0e99d9f99e5f373c3d97`, job `153531431047` success; artifact `17016080909`, SHA256 `b523ea923713161e0bbec0aeb932cb7962b75ba73837afcca439d0a4a72341ad`.
- [ ] Run №264 / ID `49829713200`, head `90c6a95b10ef1ed2ba9c81c0b6abffbdf6e8a2cb`: in_progress; expanded candidate trace includes `0x0804B334`, `0x0804ACAE`, `0x08032614`.
- [ ] Run №265 / ID `49829746183`, head `5d4bc1db3b104d6f1ebc67f09f284b4c371a65f2`: in_progress; expanded dispatch windows include `0x0804B284..0x0804B360`, descriptor thunk/callback.
- [ ] Run №266 / ID `49830028731`, head `0480265ea2739f6db2c5135c0bd4707a8842ac4d`: in_progress; selector/global XREF scan includes global callback slots `0x20014668/0x20014670`.
- [ ] Run №267 / ID `49830720861`, head `5104625c50546c8a97230710fe265016af59f5fe`: in_progress; selector/global XREF scan additionally includes descriptor arrays `0x20002C70..0x20002C8C`.
- Все четыре runs проверять до artifacts/conclusion; отсутствие artifact пока не считать ошибкой. HEX не изменялся.


### Результаты run №264: descriptor callback и scheduler flag

- [x] Run №264 / ID `49829713200`, commit `90c6a95b10ef1ed2ba9c81c0b6abffbdf6e8a2cb`, job success; artifact `17015721986`, SHA256 `498ed21280e2003471eb4d69cb6787e84f321337321a840969c62aacfb49c637`.
- [x] `0x08032614` — минимальный callback: `MOVW/MOVT 0x20000168; MOVS R1,#1; STRB R1,[R0]; BX LR`. Он только устанавливает descriptor-dispatch pending flag `0x20000168=1`; selector `0x20014960` и NDTP MSG не пишет.
- [x] `deep-ram-trace.md` обнаружил два чтения этого флага: `0x080318BA` и `0x08031A36`. Есть также family writers `0x0803261E..0x080327C8`, которые устанавливают этот флаг разными callback handlers.
- [x] Следовательно, реальная цепочка после global callback выглядит так: `0x0804B1FC` выставляет `0x20017A68` -> `0x0804ACAE` -> descriptor dispatcher `0x08032FD0` -> callback `0x08032614` -> pending flag `0x20000168` -> scheduler readers `0x080318BA/0x08031A36`. Следующая точка поиска — scheduler dispatch loop и RAM callback arrays, а не MSG writer.
- [x] `trace_dispatch_chain.py` расширен windows для scheduler readers `0x08031860..0x08031910` и `0x080319E0..0x08031A70`, commit `b1778e697496eb35be05df2769b44280eaa5f302`.
- [x] `trace_selector_event_globals.py` расширен XREF-целями для pending flag `0x20000168` и соседних scheduler state bytes/pointers `0x20000160/61/64/69/6D/6F`, commit `19cf6555663c924a86ff4443d96db4fa93eeb7b9`.
- [ ] Runs №265/266/267/268/269 должны показать полный scheduler windows, global callback slot reads и descriptor array writes/readers; после completion проверить все artifacts.
- HEX не изменялся.


### Содержимое selector descriptor table 0x0805C144

- Декодированы Flash words `0x0805C144..0x0805C17C` из HEX artifact. Четыре записи содержат пары data pointers:
  - `0x0805F7EE` + `0x0805F188`: текст «01-Вызов пожарной службы»;
  - `0x0805F674` + `0x0805F134`: «02-Вызов полиции»;
  - `0x0805F5A2` + `0x0805F96A`: «03-Вызов скорой медицинской помощи»;
  - `0x0805F47C` + `0x0805F134`: «04-Вызов ГИБДД».
- Значит, callback `0x08043970` выбирает/обновляет строки emergency-services menu в `0x20002C88/0x20002C8C`, а не function pointers. Не трактовать этот table как массив callback code addresses.
- Descriptor callback `0x08032614` устанавливает pending UI/dispatch byte `0x20000168`; связь с NDTP MSG пока не доказана. Глобальная callback/descriptor цепочка, вероятнее всего, относится к UI/emergency-service menu, и должна оставаться отдельной от NDTP object/MSG writer до доказательства обратного.


### Результаты run №265/266 — callback callsites и global object slots

- [x] Run №265 / ID `49829746183`, commit `5d4bc1db3b104d6f1ebc67f09f284b4c371a65f2`, job success; artifact `17016240883`, SHA256 `7e50e2b042a894de34327f94860dd9af1ff410a276db4655ef5dc6bb2a1099cc`.
- [x] Run №266 / ID `49830028731`, commit `0480265ea2739f6db2c5135c0bd4707a8842ac4d`, job success; artifact `17017030027`, SHA256 `bea987e923d177435c57532d8995e821c4a7cdfe24a147c313d5c238a19842bd`.
- [x] Полный список indirect callsites после load callback fields содержит только один call через displacement +0x5C0: `LDR [R4,#0x5C0]` в `0x0804B084` -> `BLX` в `0x0804B08C`. Его единственный прямой caller `0x0804CBC4` передаёт R0=NDTP object `0x20014EB8`; это вызов NDTP slot `0x20015478`, не global object slot.
- [x] XREF для global address `0x20014670` (base `0x200140B0`+0x5C0) нашёл writes `STRH` в `0x08049232/0x08049328` и callback-pointer store `STR.W` в `0x0804B1E6`; reads только `LDRH` в `0x08049280/0x080492E0`. Ни одного constant-proven word read или BLX через global slot не найдено. Поэтому invocation callback `0x0804B1FC` через этот slot **не доказан**; его flag store `0x20017A68` пока не считать активным runtime path.
- [x] Global slot `0x20014668` (+0x5B8) отличается: есть word reads `0x0804AFFC/0x0804B026`, а `0x0804B026` загружает callback для BLX `0x0804B02E`; writers `0x0804217E/0x08049CC4/0x0804B036/0x0804B1F4/0x0804B5E2/0x0804B642`. Это реальный global callback field, его targets ещё нужно восстановить.
- [ ] Вывод: global callback `0x0804B1FC` — пока потенциально мёртвая/неиспользуемая ветка (store найден, вызов не найден); продолжить по реальному slot +0x5B8 и по scheduler/event flag `0x20000168`. Не смешивать с NDTP callback +0x5C0.


### Результаты run №267 — XREF динамических descriptor arrays

- [x] Run №267 / ID `49830720861`, commit `5104625c50546c8a97230710fe265016af59f5fe`, conclusion success; artifact `17016496526`, SHA256 `96693889cc5958e9e1f4b987534ce62ee5210c68e9d3ed3286bd0c366144991e`.
- [x] Source array writes: `0x20002C70` stores в `0x08033044/0x08042738/0x0805371E/0x080537E6`; `0x20002C74` stores в `0x08053730/0x080537F2`; `0x20002C78` stores в `0x08033048/0x0804273C/0x08053732/0x080537F6`; `0x20002C7C` stores в `0x0803304A/0x08053740/0x080537FA`. Constant-proven reads source array не нашлись, поскольку dispatcher получает base через descriptor field +0x18; не считать это отсутствием чтения.
- [x] Copy array: slot0 `0x20002C80` reads в `0x08031BFC/0x08031DC0`, writes в `0x08033010`; slot1 `0x20002C84` не имеет constant-proven access; slot2 `0x20002C88` имеет 15 writes (включая selector updater `0x08043970` и другие event/UI updates); slot3 `0x20002C8C` имеет 7 writes. Эти слоты выглядят как динамические context/data pointers; определить семантику по consumers.
- [x] Active descriptor pointer `0x20002C0C` не имеет constant-proven access в этом scan; dispatcher store/load идёт через R0/descriptor alias.
- [ ] Следующий шаг: disassemble consumers `0x08031BFC/0x08031DC0`, indexed writer `0x08033010`, source writers `0x08033044/0x08042738/0x0805371E/0x080537E6`; проверить, могут ли они вызывать `0x0802C7D4` или лишь обновляют UI data.
- [ ] Runs №268/269/270/271 продолжаются; их artifacts должны включить scheduler windows и новые candidate targets. HEX не изменялся.


### Результаты run №269 — scheduler flag и descriptor arrays

- [x] Run №269 / ID `49831403832`, commit `19cf6555663c924a86ff4443d96db4fa93eeb7b9`, conclusion success; artifact `17015178375`, SHA256 `6d38c7550c432a5a9db62fc524cdd5f4926852761d5c6138b004ad33c552990a`.
- [x] Pending flag `0x20000168` имеет readers `0x0802C89E`, `0x080318BA`, `0x08031A36`; writers `0x0803261E..0x080327D4`, `0x0804A146`, `0x08053660/0x08053688/0x080536A0`. Новая точка чтения `0x0802C89E` требует отдельного CFG trace.
- [x] Descriptor source array `0x20002C70..0x20002C7C` имеет writers `0x08033044/48/4A`, `0x08042738/3C`, `0x0805371E/30/32/40/E6/F2/F6/FA`; direct reads не видны из-за base pointer, загружаемого через descriptor +0x18.
- [x] Copy array `0x20002C80` читается в `0x08031BFC/0x08031DC0`, пишется в `0x08033010`; `0x20002C88/8C` преимущественно заполняются data pointers для selector/UI descriptor entries. Slot1 `0x20002C84` не имеет constant-proven accesses.
- [ ] Добавить CFG windows для `0x0802C88C..0x0802C8CC`, `0x08031B80..0x08031C50`, `0x08031D80..0x08031E30`, `0x08033010..0x08033070`; установить, кто читает pending flag и вызывает ли code pointer из copy slot0.


### Результаты scheduler CFG run №268 и следующий проход по task table

- [x] Run №268 / ID `49831381692`, commit `b1778e697496eb35be05df2769b44280eaa5f302`, conclusion success; artifact `17015673035`, SHA256 `84272c597556366d0117f6170b4420ea8992b78bcb8c04ce95b614429bebbc84`.
- [x] Scheduler loop `0x08031860..0x0803191E` проходит 16 task records по stride `0x1C` от base `0x20000354`. Для каждого task читает status byte +5 и counters +4/+6/+7; pending flag `0x20000168` копируется в record+8 по `0x080318C0`.
- [x] При подходящем event counter scheduler загружает callback pointer из record+0x10 (`0x080318B8`) и вызывает его через `BLX R2` в `0x080318C4`; другой branch загружает record+0x14 в `0x080318D4` и вызывает через `BLX R3` в `0x080318E2`. Это подтверждённый generic task callback dispatch.
- [x] Второй reader `0x08031A36` проверяет pending flag `0x20000168` на порог >=2 и входит в отдельный task/event path.
- [x] Обнаружен ещё один reader `0x0802C89E` того же pending flag; его code block не покрывался прежними окнами.
- [x] `trace_selector_event_globals.py` теперь отслеживает callback/data fields +0x0C/+0x10/+0x14/+0x18 во всех 16 task records; commit `f2eccaf005de4b72cc4b62ea11cc82f19a8b7e6e`.
- [x] `trace_dispatch_chain.py` расширен окном scheduler tail `0x08031910..0x08031990`; commit `99a690f8e8269f071f72d9c36b3871e1ff7b0568`.
- [ ] Следующий критерий: определить, какой из task record callback pointers вызывает `0x0802C7D4` или его wrapper; если ни один слот не содержит этого pointer и нет direct call, sentinel30 consumer можно считать statically unreachable на найденных task-dispatch paths.


### Следующий scan task-table registration и pending reader (2026-12-16)

- [x] `trace_ndtp_candidate_callees.py` добавлены targets `0x0802C88C/0x0802C89E` для reader pending flag; commit `2dee61fd564b6231e715a2970980a4d4a12d761a`.
- [x] `trace_dispatch_chain.py` добавлено окно `0x0802C88C..0x0802C8CC`; commit `57dc33a46fd02d339f8a5b8b6e3f8c939e758072`.
- [x] `trace_selector_event_globals.py` расширен на 64 поля task records: offsets +0x0C/+0x10/+0x14/+0x18 для 16 slots от `0x20000354`; commit `f2eccaf005de4b72cc4b62ea11cc82f19a8b7e6e`.
- [x] `trace_dispatch_chain.py` дополнено окно scheduler tail `0x08031910..0x08031990`; commit `99a690f8e8269f071f72d9c36b3871e1ff7b0568`.
- [ ] Runs №272 / ID `49832890974` (candidate targets), №273 / ID `49832917202` (pending-reader window), №274 / ID `49833164166` (all task-slot XREFs), №275 / ID `49833187835` (scheduler tail) — проверить завершение и artifacts. После этого восстановить все task callback pointers и найти/исключить вызов `0x0802C7D4`.


### Candidate pending-state callback 0x0802C876 → 0x08054236

- Первоначальная трактовка `0x0802C88C` как самостоятельного thunk/callback была неточной. Полная CFG показывает, что `0x0802C876` — функция pending-state callback, а `0x0802C88C` — её epilogue (`POP.W {R4,LR}; B.W 0x08054236`), не отдельная task entry.
- `0x08054236` сам формирует глобальный NDTP base `0x20014EB8`, читает +0x5BA и записывает `3` только если поле равно 0. Caller R0 не является обязательным NDTP pointer: helper перезаписывает R0 своим глобальным base.
- Candidate function `0x0802C876` пока не подтверждена как зарегистрированная: raw Thumb pointer `0x0802C877` найден в pointer-like data region по `0x08062A7E`, но consumer неизвестен. Обнаружен отдельный 2-slot scheduler `0x200001FC` с callback fields +0x14, который ещё проверяется; reachability не исключена.


### Проверка task callback thunk pointer (run №276)

- `trace_dispatch_chain.py` теперь ищет Thumb pointer `0x0802C88D` и helper `0x08054237` в MOVW/MOVT, raw pointer words и dispatch windows; commit `ef6a6400bfd001976e11a9d2532aad19c190266e`.
- Actions run №276 / ID `49833793676`, head `ef6a6400bfd001976e11a9d2532aad19c190266e`, completed / success (проверено по GitHub Actions API).
- Runs №272–275 также completed / success; artifacts проверены. Итоговый разбор task-table XREFs и scheduler tail добавлен ниже.



### Результаты task-table callback scan — runs №272–276 (2026-12-16)

- [x] Повторно проверены статусы runs №272–276: все пять завершились `completed / success`. Артефакты каждого run доступны, не expired на момент проверки:
  - №272 / ID `49832890974`, commit `2dee61fd564b6231e715a2970980a4d4a12d761a`, artifact `17017636128`, SHA256 `ab1829f0d98b75bb104b22d0b608e6c377586238222a0a5d03d190aea7dd16a3`.
  - №273 / ID `49832917202`, commit `57dc33a46fd02d339f8a5b8b6e3f8c939e758072`, artifact `17017146706`, SHA256 `2aeed3433fafb44d1d5a5f12c50132ed86c8b0973b9cb05a74a78ac8b7b7e978`.
  - №274 / ID `49833164166`, commit `f2eccaf005de4b72cc4b62ea11cc82f19a8b7e6e`, artifact `17017840280`, SHA256 `ab82f9bb7385e676c8b22ddf14d8eae4b69ecc7c961ddb9948162e05220d64e6`.
  - №275 / ID `49833187835`, commit `99a690f8e8269f071f72d9c36b3871e1ff7b0568`, artifact `17015938610`, SHA256 `1ee0caf60fd1ff03a382e09babc8e2c7e058cd6eb03661420a090ea13129f8b0`.
  - №276 / ID `49833793676`, commit `ef6a6400bfd001976e11a9d2532aad19c190266e`, artifact `17017336867`, SHA256 `ce13bb6e016d21a71e5f161e4550ef0f19754214d58e29836d4f8cc26fc89139`.
- [x] Все пять workflow jobs `compare` завершились success; основные шаги, включая HEX comparison/Thumb scan и artifact upload, также success. Это подтверждает успешность статического анализа, но не поведение прошивки на устройстве.
- [x] Run276 pointer scan: raw Flash pointer `0x0802C88D` не найден; raw Flash pointer `0x08054237` не найден; MOVW/MOVT materialization `0x0802C88D` не найден. Найдено другое значение: `0x0802C8CD` формируется в `0x080317FA/0x080317FE`. Следовательно, нельзя считать, что task table регистрирует thunk `0x0802C88C`.
- [x] Сопоставление с task-table XREF report: startup/config code по адресу `0x080317FA..0x0803182E` помещает `0x0802C8CD` в task-record fields `0x2000044C` (slot 8, +0x18; store `0x08031808`) и `0x20000468` (slot 9, +0x18; store `0x0803181C`). Для этих полей сохраняются также периодические значения из `[R0+0x3AD]`.
- [x] Scheduler tail подтверждает, что при соответствующей ветке он читает record+0x18 в `0x08031916`, затем проходит через `0x080318DE..0x080318E2` и вызывает этот callback через `BLX R3`. Таким образом, доказан task callback `0x0802C8CC` (Thumb pointer `0x0802C8CD`) для slots 8 и 9, но это **не** thunk `0x0802C88C`.
- [x] Функция `0x0802C8CC` проверяет bit7 в `0x20013C8D` (через `0x20013C78+0x15`), затем вызывает `0x0803BF06`, `0x080324C6`, `0x080536A8` и tail-branches к `0x08023BD0`. В ней нет прямой записи NDTP `+0x5BA`; входной R0 перезаписывается адресом глобальной структуры до проверки.
- [x] Scheduler передаёт callback через регистр R0, указывающий на task-record counter/context (в ветке loop он формируется как record+4), а не доказанный NDTP base `0x20014EB8`. Поэтому даже совпадение callback не доказывает NDTP argument.
- [x] Candidate `0x0802C876 → 0x08054236` остаётся недоказанно зарегистрированным: raw pointer `0x0802C877` встречается только в opaque data по `0x08062A7E`, без установленного consumer. Helper сам формирует NDTP base, поэтому аргумент caller не требуется; неизвестна runtime reachability candidate function.
- [x] Уточнение по охвату: task-table scan охватывает найденный scheduler loop (16 records, stride `0x1C`) и поля +0x0C/+0x10/+0x14/+0x18. Отсутствие pointer в исследованных raw/MOVW/MOVT references не исключает произвольные runtime stores, aliasing или другой dispatcher; не объявлять thunk глобально unreachable.
- [x] Writers/gates task slots 8/9 проверены: config bytes `0x20014020/21` включают запись callback `0x0802C8CD` при bit 2; это EFD1 callback, не state-3 helper. Startup clear и range validation также найдены.
- [ ] Следующий шаг: проследить source `0x20002C51` и event-class values, которые попадают в MSG event routine; отдельно продолжить доказательство dynamic registration/reachability `0x0802C876` и sentinel consumer `0x0802C7D4`.
- [x] HEX не изменялся; выводы основаны на статическом анализе и artifacts runs №272–276, без runtime-трассы физического устройства.

### Уточнение корневой цепочки MSG: main-loop state gate и reserved selector 7 (2026-12-16)

- [x] `0x08058700` — повторяющийся main-loop dispatcher. В каждом проходе он вызывает `0x0803EA34` (`BL` в `0x08058742`), затем `0x08035A72` (`BL` в `0x08058750`) и далее продолжает цикл с `0x08058700`.
- [x] `0x0803EA34` — отдельный state-gate/selector-producer. Он читает NDTP+0x5BA в `0x0803EAFE`. При state=0 вызывает `0x0804A14C`, затем записывает selector 7 в `0x20014960` в `0x0803EB5A`. При ненулевом state не выставляет selector 7 и вместо этого активирует NDTP+0x664/continuation path.
- [x] `0x0803EBF0` — отдельная MSG event routine; она не читает NDTP+0x5BA в собственной CFG. RTC caller `0x08035A72` вызывает её, если TIME mode helper `0x08039DC4` возвращает true (mode 0 или 3) и pending event flag `0x2001E274` установлен. Дополнительный NMEA caller tail-branches из `0x0804F4FC` при совпадении event source и event mask.
- [x] В `0x0803EBF0` selector 7 явно уходит в special branch `0x0803F072`; selector 31 имеет отдельную sentinel branch. Только selector 1..6 и 8..28 достигают MSG store `0x0803F04C`. Следовательно, проверка `selector<=28` не полна без исключения 7.
- [x] Уточнено прежнее описание guard: сам `0x0803F04C` не проверяет +0x5BA напрямую. State влияет на MSG косвенно: main-loop state gate при нуле force-selects 7, а event routine этот selector не записывает. При активном state всё равно требуются допустимый selector и RTC/NMEA event.
- [x] Наиболее конкретная конфигурационная причина state=0 остаётся прежней: `ic=0` или активная непустая whitelist запись `pst%d/pnum%d`, не совпадающая с нормализованным CLIP; при такой записи CLIP не активирует state, а generic RING suppressed.
- [x] Focused scan `trace_ndtp_state3_paths.py` добавлен и прошёл CI run №279 / ID `49861379170` (success), artifact `17029053120`; direct state-3 helper tails найдены в `0x0802C84E`, `0x0802C890`, `0x08053672`. Raw `0x0802C877` найден только внутри opaque Flash data `0x08062A7E`; consumer не установлен. `0x0802C8CD` формируется в task init и регистрируется в slots 8/9; это другой callback.
- [ ] Run №280 / ID `49862935057` (добавлены main-loop/MSG event windows и globals) — дождаться завершения и проверить artifact. Run №281 после документационного update также проверить.
- [x] HEX не менялся; это статическая трассировка. Для доказательства конкретного device runtime branch нужны значения NDTP+0x5BA, selector `0x20014960`, selector source `0x20002C51`, `ic/pst/pnum`, TIME mode и event flags непосредственно во время входящего события.

### Второй scheduler: task records по 0x200001FC (2026-12-16)

- [x] Обнаружен отдельный двухслотовый scheduler, не совпадающий с 16-slot table по base `0x20000354`. Main loop helper `0x0805424E` вызывает `0x08037AB4` с index 0 и 1.
- [x] `0x08037AB4` вычисляет record base `0x200001FC + index*0x28`, проверяет byte `record+0x24`, а при нуле tail-calls callback pointer из `record+0x14` (`BX R1`). Для slot0 это `0x20000210`, для slot1 — `0x20000238`.
- [x] Другие callsites `0x0804004E` и `0x08040190` также читают и вызывают callback fields `0x20000210` и `0x20000238` через `BLX R1` при выполнении peripheral status gates.
- [x] `0x08037940` — initializer, который читает config `0x2001404F` (base `0x20013C78+0x3D7`), выбирает callback/data pointers из локальных tables и записывает их в record fields +0x18/+0x1C через `0x08037A8C/0x08037AA0`. Он вызывает `0x08037A10`, который dispatches callbacks из record+0/+4. Это не доказывает writer для +0x14.
- [x] Startup data image показывает нули в области `0x200001FC..`; значит, callback fields +0x14 не получаются из исходного `.data` initializer. В constant-proven XREF report видны reads/calls, но не найдено прямого store в `0x20000210/0x20000238`.
- [x] Raw Thumb word `0x0802C877` встречается по `0x08062A7E`, но этот адрес находится внутри неоднозначного Flash data/code blob; другие pointer-like words в том же blob не доказывают таблицу callback. Consumer/base/record layout не найден, поэтому этот hit не считать регистрацией.
- [ ] Следующий шаг: проследить generic writers/copy paths для `0x200001FC` records +0/+4/+0x14/+0x24; установить, может ли pointer `0x0802C877` поступать в slot0/slot1 callback field; найти consumer таблицы `0x08062800..0x08062B00` и восстановить event-class provenance к `0x0803EBF0`.
- [x] Это открывает новый возможный registration path для `0x0802C876`; поэтому прежнее «callback registration не найдено» ограничено 16-slot scheduler и не является доказательством глобальной недостижимости. HEX не менялся.


### State-3 callback: main-loop record dispatch analysis (runs №286–289, 2026-12-16)

- [x] Runs №280–285 failed before analysis completion because `trace_ndtp_state3_paths.py` contained literal `\\n` sequences in Python list literals (SyntaxError). This was an analysis-script defect, not a firmware finding. Script corrected in commit `951287199e388726d454cda237e514ad1291db10`; run №286 / ID `49888966220` completed success.
- [x] Workflow artifact path had the same literal-newline issue and omitted `ndtp-state3-paths.md` / `two-slot-scheduler-trace.md`. Corrected in commit `721d7c1e6c09848b23d0646af942897dfa37c8c2`; run №289 / ID `49890479763` completed success and uploaded artifact `17044086739`, which includes both reports and `fixed-hex-validation.md`.
- [x] Run №288 / ID `49889192804` completed success. Its state-3 scan confirms `0x0802C876` is a real function entry: it saves R0 in R4, calls `0x08023BD0`, tests global byte `0x2001409D == 7`, and only then branches via its own epilogue at `0x0802C88C` to helper `0x08054236`. Thus `0x0802C88C` is not a separate callback entry; the candidate callback pointer, if registered, is Thumb address `0x0802C877`.
- [x] If mode byte B is not 7, `0x0802C876` reads `record+4` and compares it with pending flag `0x20000168`; pending values 0, 14 and 15 select tail paths to `0x08053654`, `0x0805368E` and `0x08053676`. This callback ABI is compatible with a record pointer in R0.
- [x] Main-loop helper `0x0805424E` calls `0x0802DA3A`, `0x08033866`, then two-slot dispatcher `0x08037AB4` for indices 0 and 1. `0x0802DA3A` uses record base `0x200002E4`, returns if gate byte `record+0x20` is nonzero, otherwise tail-calls callback pointer `record+0x14` at `0x200002F8` with R0 still equal to the record base. Therefore `0x0802C876` is ABI-compatible with this dispatcher and is now a stronger registration candidate than the raw pointer hit alone suggested.
- [x] `0x0802D9B0`, called from `0x0804A926`, initializes part of record A: calls function pointer at `0x200002E4+0` with R0=`0x1C200`, stores `0x0802D49B` at `+0x18`, and later `0x0804A92A` clears gate byte `+0x20`. It does **not** write callback field `+0x14`; writer for `0x200002F8` remains unknown. Another dispatcher at `0x0803FDF2` also tail-calls the same `+0x14` field on a peripheral status path.
- [x] `0x08033866` is another main-loop dispatcher: it checks gate `0x20000308+0x28` and, when zero, calls callback pointer `0x20000308+0x1C` with R0=record base. `0x080337DE` uses callback fields +0/+4/+0x0C and writes data at +0x20/+0x24. This record family must also be considered when tracing `0x0802C876` registration.
- [x] Two-slot dispatcher `0x08037AB4` remains confirmed: base `0x200001FC`, stride `0x28`, callback +0x14, gate +0x24. Main loop calls it for slots 0 and 1. The initializer `0x08037940` writes +0x18/+0x1C and calls +0/+4 callbacks, but no static store to +0x14 or +0x24 was found in the focused scan.
- [x] **Correction:** the `0x0800EED4`/`0x0800EEF8` descriptor decoded earlier is a different RAM image, not the main application startup image. The actual boot descriptor table at `0x08062760` identifies the main compressed image `0x080628C0 -> 0x20000000`, size `0x8B8`; LZ decoding consumes `0x2D6` bytes through `0x08062B96`. The earlier inference that callback fields in `0x200001FC..0x20000330` start at zero was incorrect.
- [x] Raw Thumb pointer `0x0802C877` occurs at `0x08062A7E` only. That address lies in an opaque Flash region containing strings/packed data and code-like bytes; no consumer or record interpretation is proven. Treat it as an ambiguous pointer-like word, **not** evidence that the callback is registered.
- [x] Mode classifier `0x0802D5B4` reads word `0x20003196` (via `0x08023298`). It writes mode bytes `0x2001409D/0x2001409C` as: input `0x0D8B..0x0F3C` → `0x2F/2`; `0x0C73..0x0D8A` → `0x30/2`; `0x09C4..0x0C72` → `0x30/6`; `0x05DC..0x09C3` → `7/7`. For values outside these handled ranges it returns without writing those mode bytes. The exact upstream writer/source for `0x20003196` remains unknown.
- [x] Run №290 / ID `49891351386` completed success and confirmed the adjacent record dispatchers and lack of constant-proven writes to their callback fields. The later main-RAM-image decode supersedes the earlier uncertainty: task callback `0x0802C876` is initialized in slots 0/6. Remaining work is runtime gating and mode/config value tracing, not proving its registration.
- [x] HEX was not modified; runs validate static analysis only. A RAM trace is still required to prove actual callback pointer values, mode byte B, NDTP state, and selector during the event.


### Main startup image decode: task callback registration confirmed (2026-12-16)

- [x] Decoded the actual main RAM initializer referenced by the boot descriptor table at `0x08062760`: source `0x080628C0`, destination `0x20000000`, output length `0x8B8`; compressed stream length `0x2D6`, ending at `0x08062B96`. The adjacent second descriptor invokes zero-fill at `0x08020244` for RAM beginning `0x200008B8`.
- [x] The decompressed 16-record task table at base `0x20000354`, stride `0x1C`, contains:
  - slot 0: +0x0C `0x08031689`, +0x10 `0x0802C7D5`, +0x18 `0x0802C877`;
  - slot 6: +0x0C `0x080316A3`, +0x10 `0x0802C7D5`, +0x18 `0x0802C877`.
  - Thus the actual state-3 callback entry `0x0802C876` (Thumb pointer `0x0802C877`) is statically registered in task slots 0 and 6. The earlier raw Flash scan missed it because the pointer is inside the compressed startup RAM image, not stored as a raw pointer in Flash.
- [x] Other initial task callbacks: slots 4 and 5 have +0x10 `0x0802C8CD` and +0x18 `0x0802C8FD`; slots 8 and 9 have no initial +0x18 callback and are conditionally populated by the separate +3A8/+3A9 config-bit logic. This reconciles the earlier run276 XREF result with the actual startup image.
- [x] Scheduler prepass `0x08031830` iterates all 16 records, calls +0x0C hardware pollers and merges their boolean return into status byte +5. For slots 0/6 the pollers are `0x08031689` (base `0x40021000`, mask `0x1000`) and `0x080316A3` (base `0x40021000`, mask `0x0400`); slots 4/5 similarly poll base `0x40020400` with masks `0x0400`/`0x0800`. The timed dispatcher `0x0803185C..0x08031920` dispatches +0x10 and +0x18 callbacks according to status bits and counters. For slots 0/6, +0x10 is `0x0802C7D4`; +0x18 is `0x0802C876`. Callback R0 is the task-record context pointer (record+4); `0x0802C876` reads record+8 when checking pending event code.
- [x] `0x0802C876` calls `0x08023BD0`, then tests `0x2001409D`. If it equals 7, it tail-branches via its internal epilogue at `0x0802C88C` to `0x08054236`, which sets NDTP `+0x5BA=3` if zero. This is now a confirmed registered callback path, not merely a candidate.
- [x] `0x0802C7D4` (registered in slots 0/6 +0x10) is a second state/selector gate. It calls `0x0804230E`; when that predicate returns zero, it reads config byte `0x20013E6E` (NDTP/config base `0x20013C78 + 0x1F6`):
  - value 2: tail-branches to `0x08054236` (activate NDTP state 3 if zero);
  - value 1: writes selector 7 to `0x20014960` (reserved selector path; MSG writer does not populate MSG for this selector);
  - values 0 or 3: no direct state-3/selector-7 write in this branch.
- [x] Predicate `0x0804230E` returns true for mode byte B values `2`, `0x2D`, `0x2F`, or `0x30`; otherwise it returns false and allows the `sel` branch above. The separate `0x0802C876` callback tests mode byte B exactly equal to 7.
- [x] Identified the config command: command-table entry string `sel` points to handler `0x08053155` (code `0x08053154`), whose setter `0x08053124` parses a numeric value, accepts only 0..3, stores it at `0x20013E6E`, and persists it via `0x0802BDA4`. Therefore `sel=1` selects reserved selector 7; `sel=2` enables the state-3 helper through the `0x0802C7D4` path when the mode predicate is false.
- [x] The other state-3 route remains: `0x0802D5B4` sets mode byte B to 7 when input-array element 0 at `0x20003196` is in `0x05DC..0x09C3`; then the registered +0x18 callback `0x0802C876` activates state 3 on its scheduler cycle.
- [ ] Next: trace where `0x20003196` is populated and how `sel` is restored from persistent storage at boot; then establish whether the mode classifier and `sel` branch are actually active on the user's device. Also inspect the callback's downstream selector transitions to confirm why selector 7 remains selected (if it does).
- [x] HEX remains unchanged. The callback registration and config semantics are static facts; actual values of `sel`, mode byte B, pending flags, NDTP state and selector on the device are not yet observed.


### Final narrowing: boot order, sel restore and MSG-empty state gate (2026-12-16)

- [x] Main reset path processes the two boot descriptors before entering the application: compressed main RAM image `0x080628C0 -> 0x20000000` and BSS zero-fill beginning `0x200008B8` for `0x26140` bytes. Therefore `0x20003196` is initially zeroed.
- [x] Startup call order in `0x0804C2E4`: `0x0802F3DA` runs first (and calls mode classifier `0x0802D5B4`), then `0x08042C94` restores persistent config, then other initializers. Thus classifier reads input-array element 0 at `0x20003196` before config restore; with BSS zero-fill and no earlier writer found, it leaves mode bytes unchanged (mode B remains 0). No second direct caller of `0x0802D5B4` or direct writer to `0x20003196` has been found.
- [x] `0x08042C94` loads a `0x410-byte config image from persistent buffer `0x200031A8` into `0x20013C78`; field `sel` at offset `+0x1F6` is inside that restored block. If persistent data is invalid, it calls defaults routine `0x08058E98`; that routine does not write `+0x1F6`, so the BSS-zero default for `sel` is 0. Handler `0x08053124` updates the same byte and persists it through `0x0802BDA4`.
- [x] Main loop order at `0x08058724..0x08058750`: first calls 16-slot scheduler `0x0803185C` (which includes status prepass `0x08031830`), then calls state/selector gate `0x0803EA34), then later helper `0x0805424E` dispatches the separate record-A/record-B/two-slot callbacks. Therefore task callback `0x0802C7D4` can set NDTP state before the same iteration's state gate.
- [x] For task slots 0 and 6, +0x0C callbacks are hardware pollers, not unconditional bit setters: `0x08031689` queries peripheral base `0x40021000` with mask `0x1000`; `0x080316A3` queries the same base with mask `0x0400`. Each returns 1 when the masked status is clear; scheduler prepass merges that return into status byte +5 bit0. When the resulting bit0 and timer threshold permit, the timed dispatcher calls +0x10 callback `0x0802C7D4`. For these records the +0x1E threshold is the high halfword of the next record's +0 word (zero), so the `sel` decision is reached early whenever the relevant hardware poller returns 1. Its value-2 path can set NDTP state3 before `0x0803EA34` runs.
- [x] Static decision table when `0x0804230E` returns false (the startup/default mode-B=0 case):
  - `sel=0` or `sel=3`: no state3 activation from `0x0802C7D4`; if CLIP/RING also fail to activate state1, the state gate sees state0 and selects reserved selector7.
  - `sel=1`: `0x0802C7D4` writes selector7 directly.
  - `sel=2`: `0x0802C7D4` calls `0x08054236`, setting NDTP state3 if it was zero.
- [x] Mode-B=7 remains a second state3 route through slot +0x18 callback `0x0802C876`, but startup classifier runs before config restore and sees zeroed input-array element 0. This route needs a later write to `0x20003196` plus a re-execution of the classifier; neither has been found statically.
- [ ] Remaining device-specific fact: actual persisted `sel` value. Static firmware proves the default is 0 when no valid persistent config exists, but cannot reveal the user's EEPROM/NVM contents. The most likely static explanation for empty MSG is `sel=0/3` plus no CLIP/RING whitelist activation, or `sel=1` forcing selector7. Verify `0x20013E6E` / `sel` on the device before changing it.
- [x] No HEX modification. This is the narrowest static root-cause result; final confirmation requires the device's current `sel`, whitelist and runtime RAM values.


### Runtime configuration map for final device check (2026-12-16)

- [x] `ic` command-table entry: string at `0x080606D3`, handler pointer `0x08041A95` (code `0x08041A94`). It accepts values 0..2, stores at config base `0x20013C78 + 0x1E = 0x20013C96`, and persists through `0x0802BDA4`. CLIP/RING handlers test this byte for nonzero.
- [x] `pst%d` records: `pst0=0x20013F78`, `pst1=0x20013F88`, `pst2=0x20013F98`. Handler accepts index 0..2 and status 0..3.
- [x] `pnum%d` strings: `pnum0=0x20013F79`, `pnum1=0x20013F89`, `pnum2=0x20013F99`; each slot is 16 bytes, number length <=14 plus terminator.
- [x] Active whitelist predicate is `(pst & 0xFE) == 2` and nonempty pnum. CLIP must match the normalized incoming number against one of these active pnum slots; only then, with `ic != 0`, does CLIP activate NDTP state1.
- [x] RING with `ic != 0` activates state1 only if there are no active nonempty whitelist records. If at least one active nonempty record exists, generic RING activation is suppressed; the subsequent CLIP must match.
- [ ] Final device check should capture `ic` at `0x20013C96`, `sel` at `0x20013E6E`, three `pst/pnum` pairs above, NDTP state `0x20015472`, selector `0x20014960`, mode B `0x2001409D`, pending flag `0x20000168`, and MSG field `0x20015496` during an incoming CLIP/RING cycle.


### Factory-default config values and strongest whitelist diagnosis (2026-12-16)

- [x] Defaults routine `0x08058E98` explicitly writes halfword `1` at config offset `+0x1E`; therefore factory-default `ic=1` at address `0x20013C96`. It does **not** write `+0x1F6`, so factory-default `sel=0`.
- [x] The three `pst/pnum` slots remain zero/empty in the BSS-backed default config because the defaults routine does not populate offsets `+0x300..+0x32F`. Thus a factory-default device has `ic=1`, `sel=0`, and no active nonempty whitelist records.
- [x] Consequence: with factory defaults, a RING event should activate NDTP state1 through the generic RING path (because `ic != 0` and there are no active nonempty whitelist records). If the device receives RING but state remains 0, the strongest configuration suspect is a valid persisted config containing at least one active nonempty `pst/pnum` slot that does not match the incoming CLIP; this suppresses generic RING activation and the CLIP match path then fails. Alternative suspects are `ic=0`, RING handler not reached, or a later reset.
- [ ] Verify on device: read `ic`, `sel`, all three `pst/pnum` slots, and compare the normalized incoming caller number with each active pnum. Do not clear or rewrite persistent config until its current contents are captured.

### Command-table mapping for whitelist and mode settings

- [x] `pnum%d` command-table entry: string pointer `0x080606E8`, handler Thumb pointer `0x0805020F` (code `0x0805020E`).
- [x] `pst%d` command-table entry: string pointer `0x0806070D`, handler Thumb pointer `0x0805028B` (code `0x0805028A`).
- [x] `ic` command-table entry: string pointer `0x080606D3`, handler Thumb pointer `0x08041A95` (code `0x08041A94`).
- [x] `sel` command-table entry: string pointer `0x08060840`, handler Thumb pointer `0x08053155` (code `0x08053124` via wrapper `0x08053154`).

### Продолжение трассировки selector source и отчётов XREF (2026-12-17)

- [x] Перед продолжением перечитаны актуальные PLAN.md и msg-empty-root-cause.md; последние Actions runs №302–306 (IDs 49896642837, 49896927272, 49897062965, 49897417884, 49897537287) завершились success. Run №306 использует commit aa76a6069cf0888f278609bdb27e55a76f62e8de; artifact ID 17046387193, SHA-256 10796df8e891f4d9b2adbeba5c4509174b94ed9aaa3fbc6af0f2223cf1956b8a.
- [x] Перепроверен код генератора global-20002c51-trace.md: предыдущий проход отслеживал MOVW/MOVT, но не разрешал PC-relative LDR literal как источник адреса 0x20002C51. Добавлен отдельный консервативный проход для PC-relative literal loads и последующих локальных MOV/ADD/SUB aliases, чтобы находить обращения, которые старый XREF мог пропустить.
- [x] В trace_selector_event_globals.py исправлена запись отчёта: ранее "\\n" в Python-литерале формировал буквальные символы backslash+n вместо переносов строк. Теперь отчёт будет сохраняться с нормальными строками.
- [ ] Дождаться Actions run после этих изменений и проверить generated selector/global reports. До получения нового отчёта не делать выводов о полном списке writers 0x20002C51.
- [ ] Следующий аналитический вопрос после XREF: восстановить, кто заполняет таблицу/массив, читаемый dispatcher 0x08032FD0, и связать каждую запись с фактическим callback owner. Проверить, какая из этих веток устанавливает selector source 0x20002C51 перед копированием в 0x20014960.
- [x] HEX не изменён; патчи ограничены Python analysis scripts. Runtime trace устройства по-прежнему отсутствует.


### Проверка Actions №307/308 и selector-source trace (2026-12-17)

- [x] Run №307 (commit `b9221c4a1ee689f799691c060fe0234dee5f645c`) completed success; artifact ID `17076809766`.
- [x] Run №308 (commit `0a6577c80751d78c12bc6731df064c1503de94b6`) completed success; artifact ID `17078921507`.
- [x] Проверен generated selector-event-global-xrefs.md: реальное форматирование строк исправлено; семь writer и шесть reader для `0x20014960` подтверждены.
- [x] Найдены явные пути к `0x20002C51`: increment/decrement handlers `0x080326A0` и `0x080326E2` изменяют значение, зеркалируют его в config `0x20014084`, сохраняют конфигурацию и выставляют pending byte `0x20000168=0x17`.
- [x] Семейство `0x08043970..` обновляет descriptor из Flash table `0x0805C144` в RAM `0x20002C88`; thunk `0x08053224` копирует `0x20002C51` в NDTP selector `0x20014960` и вызывает dispatcher `0x08032FD0`.
- [ ] Не считать весь PC-literal alias список доказанными writers: проход линейный и может переносить регистровую provenance через границы функций. Явные MOVW/MOVT windows надёжнее.
- [ ] Установить владельцев/callers для handlers `0x080326A0/0x080326E2`, descriptor callbacks `0x08043970..` и десяти raw pointer entries `0x08053225` в `0x0805C624..0x0805C720`; затем доказать runtime path в thunk.
- [x] Обновлён msg-empty-root-cause.md с этими выводами и ограничениями. HEX не менялся; runtime trace отсутствует.

### Callback-record ownership follow-up (2026-12-17)

- [x] Сверены фактические поля десяти записей `0x0805C624..0x0805C720` с алгоритмом dispatcher `0x08032FD0`: dispatcher использует `+0x14` как вызываемый указатель и `+0x18` как список pointer entries. В исследуемом семействе `+0x14` — чётные data addresses (`0x0805C320`, `0x0805C33C`, ...), тогда как `+0x00` содержит `0x08053225`; следовательно, это семейство не может быть напрямую передано этому dispatcher в том же формате.
- [x] Подтверждено, что global object `0x200148B4` получает callback `0x0804FD5D` (код `0x0804FD5C`) из конструктора `0x08051FD6`; dispatcher `0x080531DE` вызывает поле object+0x5C. Это не `0x08053224`.
- [ ] Усилен `trace_callback_registration.py`: добавлены поиск raw Flash pointer words на каждый record base и консервативное отслеживание PC-relative LDR literal, ADR, MOVW/MOVT и ADD/SUB для вычисления ссылок на record family. Проверить новый отчёт по результату Actions.
- [ ] Следом классифицировать функции во втором поле `+0x04` (например, `0x0804B93E`, `0x08043970`) и найти таблицу/объект, который загружает `+0x00` и `+0x04` как callbacks. Не считать raw pointer совпадение доказательством живой регистрации.
- [x] Run №309 ещё выполнялся на момент проверки; его результаты не выдавать за завершённые. HEX не менялся.
### Indirect callback owner windows

- [ ] Добавлены контекстные окна вокруг косвенных вызовов `BLX R0` в `0x08057A2E` и `0x08057C36`. Цель — восстановить, из какого поля/таблицы загружается адрес callback, и сопоставить layout объекта с десятью records в `0x0805C624..0x0805C720`.
- [ ] Проверить вывод после Actions run №311 (следующий workflow после №310). Не приравнивать косвенные вызовы к исследуемой таблице без совпадения базы/смещения.

### Отдельный отчёт о владельце callback-record family

- [x] Создан `firmware-analysis/callback-record-ownership.md`: десять записей с `0x08053225` имеют stride `0x1C`, но не совпадают с layout descriptor, потребляемым `0x08032FD0` (его поля +0x14/+0x18).
- [x] Для известного объекта `0x200148B4` доказан другой callback: `0x0804FD5C` в поле +0x5C.
- [ ] Найти owner десяти records через косвенные вызовы `0x08057A2E` и `0x08057C36` и вычисляемые ссылки на записи.
- [ ] Дождаться run №309/310/311 и проверить generated reports. Runtime-путь `0x08053224` в MSG builder ещё не доказан.


### Run №309: targeted NDTP CFG and callback-table provenance

- [x] Run №309 completed success (ID `49978066962`, artifact `17082475060`).
- [x] Targeted CFG proves NDTP object base at callsite `0x0804E2F0`: R4=R0=`0x20014EB8`; the former `0x2001F128` inference is explicitly discarded as an unreachable linear-scan false positive.
- [x] MSG read/write identity reconfirmed: builder `0x08034004` reads +0x5DE; writer `0x0803F04C` writes +0x5DE, effective address `0x20015496`.
- [x] Actual NDTP callback registrar `0x0804E714` and tables `0x0805E1C0`, `0x0805E260`, `0x0805E3B4` identified; 5-word/0x14 stride; +0x08 is installed at object+0x5C0.
- [x] Confirmed callback candidate `0x0804AF72` writes a display string to object+0x5CA, not MSG.
- [x] Separated C624-family `0x08053225` records from the actual NDTP callback tables; no proof they are on the NDTP path.
- [x] Found special EFD1 gate: `0x0802C8CC` tests bit7 of `0x20013C8D`; factory default `0x08058EBC` writes value 1 (bit7 clear). Do not yet infer this gate blocks every normal MSG write.
- [ ] Trace runtime-reachable event entries `0x08035A8E` and `0x0804F4FC` into `0x0803EBF0`, and determine when selector <=28 reaches writer `0x0803F04C`.
- [ ] Check Actions №310–312 for updated callback-record xrefs and report syntax. HEX unchanged.

### MSG event-source CFG follow-up

- [ ] Усилен `trace_msg_dispatch_provenance.py`: добавлены direct xrefs и окна вокруг RTC pending writers (`0x08039B7A`, `0x08039DBE`), validity predicates (`0x08039DC4/0x08039DE0`), main-loop gate (`0x08035A72`), второй event entry (`0x0804F492`) и вызовов из main loop (`0x08058750`). Проверить новый отчёт после Actions.
- [ ] Цель — доказать, при каких RTC/NMEA/NDTP состояниях запускается `0x0803EBF0` и какие selector values реально доходят до `0x0803F04C`; не считать optional EFD1 bit7 gate обязательным для всех MSG writes.
### RTC event-source ownership follow-up

- [ ] Добавлены окна полного RTC updater `0x08039B5C..0x08039CD0`, change detector `0x08039DEC..`, callsite xrefs и данные около callback pointers `0x0805ECC0/0x0805ECD0`. Проверить после Actions.
- [ ] Определить, какие реальные callbacks/прерывания вызывают updater и вторую event gate `0x0804F492`; установить семантику `0x20017920` и `config+0x3D6`.
### MSG event gating from Actions №315

- [x] Proved main-loop route `0x08058750 -> 0x08035A72 -> 0x0803EBF0`: it requires config byte `0x2001404E` not equal to 0 or 3, and pending byte `0x2001E274` nonzero; consumer clears the pending byte before entering handler.
- [x] Proved pending byte writer `0x08039DBE` sets it when a time/RTC value changes; `0x08039B7A` clears it in mode 0/3.
- [x] Proved second route `0x0804F492 -> 0x0803EBF0` has validity and mask/state checks using `0x20017920`; raw Thumb references `0x0804F493` at `0x0805ECC0/0x0805ECD0` are candidate registrations, not yet proven live.
- [ ] Run №316: identify callsites/owner for RTC updater `0x08039B5C`, the second event callback `0x0804F492`, and config byte `0x2001404E` semantics. Then tie event path to selector at `0x20014960` at MSG write time.
### TIME mode and NMEA event-mask findings

- [x] `0x2001404E` is the TIME-mode config byte; setter `0x0805464C` accepts 0..7, persists it, and selects `0x08039B0E` vs `0x08039B5C` using predicate `0x08039DC4`.
- [x] Predicate `0x08039DC4` is true exactly for TIME mode 0 or 3. Therefore mode0/3 uses alternate NMEA mask route; modes1/2/4..7 use RTC pending-flag route.
- [x] NMEA candidate records: `0x0805ECC0` maps `G*RMC` to callback `0x0804F492`, state `0x2001DF58`, companion `0x0804F7E3`; `0x0805ECD0` maps `G*GSA` to same callback, state `0x20014EA8`, companion `0x0804F779`.
- [x] Find the NMEA table registration routine: `0x0804A850` passes table `0x0805ECB4` and count 9 to `0x0804F90E`, which stores them in global object `0x2001789C` after clearing its 0x7C-byte entry area. Runtime callback firing and mask progression still need device evidence.
- [ ] Establish actual selector `0x20014960` at entry to `0x0803F04C`; event routing alone does not prove message code is valid.
### NMEA table-consumer search

- [x] Поиск установил статическую регистрацию NMEA table: startup path `0x0804A83E..0x0804A850` передаёт `0x0805ECB4`/9 в initializer `0x0804F90E`; запись в объект `0x2001789C` подтверждена disassembly. Проверить runtime-вызовы callback и mask `0x20017920` на устройстве.

## RTC updater call-site provenance (run №316)
- [x] Scan direct call/jump references to `0x08039B5C`, `0x08039DBE`, and `0x08039B7A`.
- [x] Confirm direct updater callers: NDTP/task initialization sequence at `0x0804C30A` and TIME-mode setter at `0x08054682`.
- [ ] Identify the periodic/indirect callback or interrupt source that invokes the RTC change detector and sets `0x2001E274`; current direct-reference scan does not establish one.
- [ ] Determine whether the RTC updater's initialization call at `0x0804C30A` seeds state only or also registers recurring work.

## NMEA parser and RTC caller follow-up
- [x] Identify parser body at `0x0804F924`: consumes byte stream, tracks parser state at object+0x60, handles '$', '*', CR/LF and validates checksum against object+0x5C.
- [ ] Establish direct/indirect receive-path reachability of `0x0804F924` and trace the successful-checksum path to table lookup and callback BLX.
- [ ] Attribute additional RTC detector callsite `0x080525A8` to its containing function and caller chain; focused run №322 is queued.


### Продолжение трассировки NMEA parser / RTC detector (2026-12-17)

- [x] Actions run №322 / ID `50080170322` и №323 / ID `50080314085` завершились success; artifacts `17128412680` и `17128834427` скачаны и проверены. Оба отчёта воспроизводят предыдущие MSG/RTC/NMEA факты; HEX не менялся.
- [x] Разобран полный успешный путь NMEA parser `0x0804F924`: после CR и успешной checksum-проверки он разбирает поля строки в локальные указатели, сравнивает первый токен с девятью записями таблицы `[object]`, при совпадении вызывает callback из записи `+0x08` через `BLX R2` в `0x0804FA2C`, затем optional companion callback из `+0x0C` через `BLX R3` в `0x0804FA3E`. Это подтверждает table-driven callback dispatch после checksum, но ещё не подтверждает, кто и когда вызывает byte-parser `0x0804F924` на реальном UART/DMA receive path.
- [x] Startup NMEA table object `0x2001789C` инициализируется таблицей `0x0805ECB4`, count 9; строки таблицы содержат callback `0x0804F493` и связанные RMC/GSA состояния. Callback gate проверяет TIME mode 0/3, update-validity flag и NMEA mask `0x20017920`, затем при нужной маске входит в MSG event handler.
- [x] RTC detector `0x08039DEC` имеет два прямых caller-а: `0x08039CC8` из RTC updater и `0x080525A8`. Контекст второго callsite показывает подготовку timestamp из локальной структуры, запись state byte `0x2001E272`, вызов detector, затем чтение callback pointer из `[r6+0x14]` и его косвенный вызов. Владелец объекта `r6` и верхний caller chain ещё не установлены; не считать этот callback доказанным источником периодического RTC event.
- [x] В `trace_msg_dispatch_provenance.py` добавлены focused windows для `0x08051F00..0x08052620`, NMEA parser/receiver, TIME-mode helper consumers и raw Thumb-pointer scan для parser/receiver. Commit `922e8a5b79694baeb7ab558819c2ec4918611689`; Actions должен автоматически запустить новый анализ.
- [ ] Следующий шаг: получить run после commit `922e8a5b79694baeb7ab558819c2ec4918611689`; по новым окнам установить enclosing function и owner для callsite `0x080525A8`, найти caller/indirect registration для `0x0804F924` и выяснить, проходит ли он через DMA/UART receive dispatcher. Затем проследить callback `0x0804F492` до selector value в MSG writer.
- [x] Firmware HEX не изменён. Все выводы — статические; фактическое выполнение callback и значения RAM на устройстве не наблюдались.


### Проверка Actions №324: фактический NMEA byte-parser path (2026-12-17)

- [x] Run №324 / ID `50082386421`, commit `922e8a5b79694baeb7ab558819c2ec4918611689`, completed success; artifact ID `17128473424`, SHA-256 `c528b733b908a06d5df24d41b1c98855efd4acbf2310bfbea4b94f68e9ff0ecb`.
- [x] Подтверждена реальная программная связь NMEA receive helper -> byte parser: setup function `0x0804A7EC` вызывает `0x0804FA44` по адресу `0x0804A80C`; внутри `0x0804FA44` цикл получает байт через helper `0x08047238` (call `0x0804FA6E` и повторный call `0x0804FB5A`), затем передаёт байт в `0x0804F924` (`0x0804FAB6`). Прямой caller parser — именно этот receive helper; ранее неизвестный parser->table callback dispatch также подтверждён.
- [x] В `0x0804F924` после CR парсер завершает строку, считает checksum через `0x08020B48`, сравнивает с сохранённой checksum; при совпадении сравнивает sentence identifier с таблицей записей по 16 байт и вызывает callback из поля +0x08 через `BLX R2` (`0x0804FA2C`), затем optional callback +0x0C через `BLX R3` (`0x0804FA3E`).
- [x] Таблица из 9 записей задаётся startup/setup кодом `0x0804A83E..0x0804A850`: base `0x0805ECB4`, count 9, object `0x2001789C`. В ней подтверждены записи с callback `0x0804F493` и строками RMC/GSA. Сам факт реального приёма валидного предложения и вызова callback на конкретном устройстве статически не гарантируется.
- [x] Run №324 artifact подтверждает, что generated fixed HEX — отдельный файл; исходный HEX сохранён, patch validation отмечает отсутствие изменений исходных байтов вне отдельной копии. Для текущей задачи исходный firmware не редактировался.
- [ ] Новый commit `09f9dca4901b7478dc9a4e36877c40dcf46cd386` добавляет полный код wrapper-а `0x08052350..0x080525C0` и прямые xrefs к нему, NMEA setup `0x0804A7EC` и receive helper `0x08047238`. Дождаться Actions и установить владельца RTC/event wrapper-а, вызывающего detector `0x08039DEC` по адресу `0x080525A8`.
- [ ] После owner tracing проверить callback `0x0804F492` -> MSG event handler -> selector snapshot/selector guard в writer `0x0803F04C`; установить точное условие, почему события не дают непустой MSG.
- [x] HEX оригинал не изменён. Все выводы статические; фактический UART/DMA трафик и callback execution на устройстве не наблюдались.


### Проверка Actions №325: владельцы RTC-wrapper и NMEA ring-buffer (2026-12-17)

- [x] Run №325 / ID `50084160545`, commit `09f9dca4901b7478dc9a4e36877c40dcf46cd386`, completed success; artifact ID `17130413362`, SHA-256 `8f5229a8949ab9d6a3e896856d2a6a534b506a1900f05e3cce85582d2213779f`, скачан как `/mnt/data/run325.zip`, распакован в `/tmp/run325`.
- [x] Установлены прямые call/jump xrefs к RTC/event wrapper `0x08052350`: `0x08041F22`, `0x080428D6`, `0x080454C8`. Первые два находятся в обработчиках, которые разбирают числовые/календарные поля из текстовых структур; например, `0x08041EB0` разбирает несколько полей через `0x08020B14`, формирует упакованные компоненты и вызывает wrapper с `R0=1`. Это доказывает, что wrapper обслуживает не только аппаратный RTC callback, но и программные пути обработки/преобразования даты-времени. Callsite `0x080454C8` расположен внутри большой dispatch-функции; его входной контекст ещё не разобран.
- [x] Полный wrapper `0x08052350` подтверждает: после обработки timestamp он записывает state byte по адресу `0x2001E272` через объектный указатель, вызывает detector `0x08039DEC` (call `0x080525A8`), затем берёт callback pointer из `[r6+0x14]`, ставит флаг `[r6+0x0F]=1` и вызывает callback через `BLX R0` (`0x080525B4`). Владельца runtime-объекта `r6` и фактическую регистрацию callback пока не установили.
- [x] Прямой caller NMEA setup `0x0804A7EC` найден: `0x0802D9AC`, являющийся tail-branch из небольшого thunk `0x0802D99C`. Сам setup вызывает `0x0804FA44`, передаёт объект `0x2001789C` и аргумент `0x20001850`, а в дальнейшей конфигурации использует адреса периферийного пространства. Это доказывает setup/re-entry программной receive-функции, но без полной трассировки init/callback цепочки не доказывает, что конкретный байтовый источник — UART или DMA.
- [x] Разобран helper `0x08047238`: это generic ring-buffer reader. Он сравнивает read/write indices в структуре, читает байты из буфера по указателю в +0, обновляет read index в +8 и возвращает число извлечённых байтов. В NMEA receive loop `0x0804FA44` helper вызывается с размером 1; у helper есть и другие независимые callers. Поэтому корректное название текущего доказанного пути: ring-buffer -> NMEA parser -> sentence-table callback; маркировка его как UART/DMA path пока преждевременна.
- [ ] Следующий шаг: проследить, кто создаёт/заполняет ring-buffer object, передаваемый в `0x0804FA44` (включая поля +0/+4/+8/+0xC/+0x10 и callback/producer registration), и установить, кто вызывает `0x0802D99C`. Отдельно разобрать caller context `0x080454C8` и объект `r6`/callback pointer `[r6+0x14]` в `0x08052350`.
- [ ] После этого вернуться к первопричине пустого MSG: отследить успешный вызов NMEA callback `0x0804F492` до selector `0x20014960` и guard writer-а `0x0803F04C`; проверить также RTC route `0x08035A72`. Пока подтверждены только статические условия и маршруты, не фактические runtime значения.
- [x] Исходный HEX не изменён. Actions success подтверждает только выполнение статических скриптов; на физическом устройстве NMEA bytes, callback execution и MSG field не наблюдались.

- [x] Follow-up скрипт `firmware-analysis/trace_msg_dispatch_provenance.py` расширен поиском MOVW/MOVT и PC-relative literal materializations базы кольцевого буфера `0x20001850`, прямых ссылок на thunk `0x0802D99C/0x0802D9AC`, а также окнами кода около setup и NMEA receive helper. Commit `0795e51086a97774ba6e88b1f15ece5549fda2fe`.
- [x] Actions run №326 / ID `50086684458` создан на этом commit; на момент записи статус `queued`. Artifact ещё не существует; результаты анализа не получены.


### Проверка Actions №326: уточнение NMEA ring-buffer и DMA-подобного producer (2026-12-17)

- [x] Run №326 / ID `50086684458`, commit `0795e51086a97774ba6e88b1f15ece5549fda2fe`, completed success; artifact ID `17132328668`, SHA-256 `c1099f76a9d864bf6099b81a80d22d280a73aecff2b57672abc5ee3ab02000ae`.
- [x] Важная коррекция предыдущей записи: NMEA receive helper `0x0804FA44` получает ring-buffer object base `0x20000050`, а не `0x20001850`. В setup `0x0804A7EC` адрес формируется MOVW/MOVT в R1 (`0x0804A7FA..0x0804A802`) и передаётся helper-у (`0x0804A80C`). Адрес `0x20001850` был ошибкой предыдущего описания; все последующие проверки вести по `0x20000050`.
- [x] По коду `0x08047238` layout объекта: +0 pointer на data buffer; +4 write index; +8 read index; +0xC ring capacity; +0x10 overflow/high-water statistic (точная семантика +0x10 требует осторожности: helper сравнивает доступную длину с этим полем и обновляет его при превышении). Helper копирует байты по [buffer+read_index], увеличивает read index, обнуляет его при достижении capacity.
- [x] В `0x0804FA44` перед чтением ring-buffer вычисляется write index: загружается значение из MMIO `0x40026444`, вычитается из global capacity/current-total `[0x2000005C]`, результат записывается в `[0x20000054]` (object+4). Затем helper `0x08047238` вызывается с object `0x20000050`, destination stack byte, count 1. Это сильный признак producer-а, который обновляет write index на основании аппаратного счётчика; DMA-подобная схема вероятна, но peripheral/channel identity ещё не установлена.
- [x] Прямой caller setup thunk `0x0802D99C` — `0x08058704`. Thunk формирует R0=`0x20014EA0`, R1=`0x2001789C` и tail-branches в `0x0804A7EC`. В самой setup-функции первый вызов `0x0804FA44` использует R0=`0x2001789C`, R1=`0x20000050`. Таким образом подтверждён путь main-loop callsite -> NMEA setup/receive helper -> DMA-counter-derived write index -> ring-buffer reader -> parser. Периодичность и корректность периферийного producer-а требуют дальнейшей проверки.
- [x] Скрипт `firmware-analysis/trace_msg_dispatch_provenance.py` исправлен: поиск адреса ring-buffer object заменён с ошибочного `0x20001850` на `0x20000050`, добавлено окно main-loop caller `0x080586D0..0x08058750`. Commit `e657f978f873b7d3523d2ee1fdc0441a10e2f2af`.
- [ ] Следующий шаг: проверить Actions после commit `e657f978...`; разобрать инициализацию `0x40026444` и data buffer pointer в `[0x20000050]`, а также кто и как заполняет data buffer. Сопоставить регистр с reference manual, только после этого называть конкретный DMA stream/channel/UART. Затем продолжить NMEA callback -> MSG selector.
- [x] Исходный HEX не изменён. Все выводы статические; физический приём данных на плате не наблюдался.


- [x] Сопоставлен MMIO адрес `0x40026444` с картой GD32F4xx: DMA1 base `0x40026400`, offset `0x44` — `DMA_CH2CNT` (counter channel 2). Это не просто «DMA-подобный» счётчик, а регистр счётчика DMA1 channel 2. Основание: GD32F4xx firmware header `DMA_CH2CNT(dmax) = REG32((dmax)+0x44)`, `DMA1 = DMA_BASE + 0x0400`; datasheet memory map относит `0x40026400..0x400267FF` к DMA1.
- [x] В соседнем коде `0x0802D9B0` найден сильный setup-кандидат: он формирует периферийный адрес `0x40011004` (USART0 data register), DMA base `0x40026400`, channel argument 2, а из ring object `0x20000050` загружает data-buffer pointer `[+0]` и capacity `[+0xC]` в DMA configuration structure. Последующие вызовы `0x080447B8`, `0x08044430`, `0x0804441E` конфигурируют/включают канал. Это статически очень сильно связывает тот же ring object с USART0 RX через DMA1 channel2; однако прямой call/xref или raw Thumb pointer на entry `0x0802D9B0` пока не найден, поэтому фактический runtime вызов этого setup routine остаётся не доказанным.
- [x] В firmware library demo для GD32F450 USART0 RX показан на DMA1 channel2; это согласуется с указанной конфигурацией, но не заменяет доказательство runtime reachability именно `0x0802D9B0`. Источники для аппаратного register map: `https://github.com/XBurst/RT-Thread-XBurst/blob/master/bsp/gd32450z-eval/Libraries/GD32F4xx_standard_peripheral/Include/gd32f4xx_dma.h`, `https://www.gd32mcu.com/data/documents/datasheet/GD32F450xx%20Datasheet_Rev2.8.pdf`.
- [ ] Следующий шаг: доказать регистрацию/вызов `0x0802D9B0` (raw Thumb pointer, startup init table, indirect dispatch) и разобрать DMA init helpers; параллельно проверить, что buffer pointer `[0x20000050]` совпадает с DMA memory address, заданным в setup. Не объявлять USART0 RX полностью подтверждённым до этого шага.

- [x] Следующий focused pass добавил окно `0x08045420..0x08045580` (второе использование ring object `0x20000050`), прямые xrefs к DMA setup helpers `0x080444DC/0x080447B8/0x08044430/0x0804441E`, поиск вызовов entry `0x0802D9B0` и raw Thumb pointer `0x0802D9B1`. Commit `bed051f2a843a5b9cf069bca59314762d9f63758`; Actions должен запуститься после текущего run.
- [ ] Actions run №327 / ID `50090726132` (commit `e657f978f873b7d3523d2ee1fdc0441a10e2f2af`) на момент записи всё ещё `in_progress`; artifact ещё не получен.


### Проверка Actions №327–328: reachability DMA setup и фактический RAM buffer (2026-12-17)

- [x] Actions run №327 / ID `50090726132`, commit `e657f978f873b7d3523d2ee1fdc0441a10e2f2af`, completed success; artifact ID `17133944310`, скачан как `/mnt/data/run327.zip`, распакован в `/tmp/run327`.
- [x] Actions run №328 / ID `50091132001`, commit `bed051f2a843a5b9cf069bca59314762d9f63758`, completed success; artifact ID `17134965687`, скачан как `/mnt/data/run328.zip`, распакован в `/tmp/run328`.
- [x] **Runtime reachability setup-функции 0x0802D9B0 подтверждена прямыми BL callsites:** `0x0804C31E` в NDTP/task init sequence, а также `0x0804A8C8` и `0x0804A926` в callback-record A initialization/activation path. Следовательно, прежнее ограничение «прямой caller не найден» снято.
- [x] Дизассемблирование `0x0802D9B0..0x0802DA38`: функция включает clock/config USART0, задаёт периферийный адрес `0x40011004`, DMA1 base `0x40026400`, channel 2; передаёт в DMA config data-buffer pointer из `[0x20000050]` и capacity из `[0x2000005C]`; затем вызывает DMA helper-ы `0x080447B8`, `0x08044430`, `0x0804441E`. Это подтверждает программный setup USART0 RX через DMA1 Channel2 в reachable init path.
- [x] **Разрешено кажущееся противоречие начального RAM-образа.** Ранее прочитанные слова `080012CB 08001281 00000000 0800DEDC` из `startup-data-decode.md` относятся к отдельному compressed block, а не к основному startup RAM image, используемому в двухслотовом scheduler trace. Основной image задаётся descriptor по `0x08062760`: source `0x080628C0`, destination `0x20000000`, length `0x8B8`, decompressor `0x080201E8`. Независимое локальное воспроизведение LZ-декодера (208 команд, 726 compressed bytes, 2232 output bytes) даёт для ring object:
  - `0x20000050 + 0x00 = 0x20000F9B` — data-buffer pointer;
  - `+0x04 = 0` — write index;
  - `+0x08 = 0` — read index;
  - `+0x0C = 0x180` — capacity (384 bytes);
  - `+0x10 = 0` — initial statistic/auxiliary field.
  Указатель `0x20000F9B` находится в SRAM и совпадает по смыслу с DMA memory destination; odd address допустим для byte transfers. Таким образом, initial data pointer не указывает во Flash: прежнее сомнение возникло из-за чтения другого compressed block.
- [x] В `0x0804FA44` DMA count register `0x40026444` (DMA1 Channel2 CNT) используется для вычисления write index; полученный byte читается ring helper-ом `0x08047238` и передаётся NMEA parser-у `0x0804F924`. В совокупности статически подтверждена цепочка USART0 RX -> DMA1 CH2 -> SRAM ring buffer `0x20000F9B` (0x180 bytes) -> NMEA parser -> sentence table callbacks.
- [x] Важно: это статическое подтверждение кода и стартовой конфигурации, не доказательство наличия реального сигнала/валидных NMEA предложений на конкретной плате или фактического callback execution. Исходный HEX не изменён.
- [ ] Следующий шаг по главной задаче: закрыть путь NMEA callback `0x0804F492` / RTC route в MSG handler `0x0803EBF0`, затем определить точное значение selector `0x20014960` на входе writer `0x0803F04C` и почему guard/предусловия оставляют MSG пустым. Не переключаться на TIME-mode экспериментальные значения без отдельного запроса.


### Продолжение: кто задаёт selector перед MSG handler (2026-12-17)

- [x] Повторно разобран focused disassembly run №328 для callback gate `0x0804F492`, RTC gate `0x08035A72`, event handler `0x0803EBF0` и всех прямых XREF к `0x20014960`.
- [x] Установлено важное отрицательное доказательство: NMEA callback `0x0804F492` не записывает `0x20014960`. Он проверяет TIME mode через `0x08039DC4`, update-validity через `0x08039DE0`, обновляет только маску `0x20017920` и при младших битах маски == 3 переходит в `0x0803EBF0`. RTC route `0x08035A72` также только потребляет pending flag `0x2001E274` и переходит в тот же handler; selector не присваивает.
- [x] Подтверждён список статически найденных записей в selector `0x20014960`: `0x0802C80E` пишет 30; `0x0802C83A` пишет 7; `0x0803EB5A` пишет 7; `0x0803EF6E` пишет 31 при `EFD1==1`; `0x0803F06E` и `0x0803F74E` сбрасывают в 0; `0x0805323E` копирует значение из `0x20002C51`. Прямые чтения включают `0x0803EF7C`, `0x0803F018`, `0x0803F060`, `0x0803F350`, `0x0803F47E`.
- [x] Writer MSG `0x0803F04C` достигается только после `cmp selector,#0x1C` / `bhi skip` в `0x0803F01A..0x0803F01C`. Значения 29..255 (включая специальные 30 и 31) не копируются в `0x20015496`; при допустимом selector 0..28 байт копируется, а счётчик object+0x658 увеличивается.
- [x] Выявлена важная развилка в коде-производителе selector 7 `0x0803EAE0..0x0803EB5A`: если NDTP state `[0x20014EB8+0x5BA]` равен 0, путь вызывает `0x0804A14C` и записывает selector=7. Если state ненулевой, эта ветвь не присваивает selector=7 и идёт по другому пути. Это делает возможным использование ранее установленного selector при уже активном состоянии; фактическое значение в момент NMEA/RTC event пока неизвестно.
- [x] `0x0802C7D4` отдельно пишет sentinel 30 при условиях по `0x20017A68` и NDTP state <=1; альтернативная ветвь пишет 7 при config byte `0x20013E6E` равном 1 (или уходит в state3 callback при значении 2). Это не следует смешивать с обычной NMEA/RTC callback gate.
- [ ] Следующий шаг: восстановить CFG/callers для selector producer `0x0803EAE0`, определить, когда/кем вызывается ветка `0x0803EB4C`, и отследить источники `0x20002C51` / table-updater `0x08043970+` до конкретного значения selector перед NMEA/RTC event. Проверить также, может ли EFD1 setter подменять selector на 31 непосредственно перед handler.
- [x] Исходный HEX не изменён; всё ещё нет runtime-снимка `0x20014960`, поэтому фактическую причину пустого MSG пока не объявлять установленной.


### Следующий проход: таблица selector callback и жизненный цикл selector (2026-12-17)

- [x] Таблица Flash `0x0805C624..0x0805C73C` содержит 10 записей со stride `0x1C`; у каждой первый callback pointer — Thumb `0x08053225` (entry `0x08053224`). Второй callback чередуется между обработчиками `0x0804B93F/0x0804B977/...` и setter-ами `0x08043971/0x080439A7/0x080439DF/0x08043A17/0x08043A4F`. Это подтверждает единое семейство дескрипторных записей, но пока не доказывает регистрацию/исполнение конкретно этой таблицы: прямой Flash pointer xref на базу записей не найден.
- [x] Descriptor `0x0805C7B8`, явно передаваемый из `0x0804A14C` в dispatcher `0x08032FD0`, имеет callback `0x08043971` на `+0x14` и список `0x0805C874` на `+0x18`. Это updater selector byte `0x20002C51` (decrement/fallback + table pointer refresh), а не selector-copy thunk `0x08053224`.
- [x] Producer `0x0803EB4C` вызывается условной веткой внутри кода `0x0803EAE0..0x0803EB7E`; при NDTP state byte `[0x20014EB8+0x5BA] == 0` он вызывает `0x0804A14C` и явно записывает `0x20014960=7`. При ненулевом state эта запись пропускается; код устанавливает служебный byte `object+0x664` и продолжает другой путь. Это допускает сохранение предыдущего selector, но ещё не доказывает причину пустого MSG.
- [x] В event handler `0x0803EBF0..` найдено условное обнуление selector в `0x0803F74E`: оно выполняется только по ветке, где локальный флаг из `[sp,#0x1C]` ненулевой (после вызова `0x08042714`). Следовательно, selector имеет несколько точек установки/сброса в общем event/parser lifecycle; нельзя считать его неизменным между вызовами.
- [ ] Следующий шаг: проследить, кто формирует/регистрирует таблицу `0x0805C624` и список `0x0805C874`, затем разобрать входы в функцию, содержащую `0x0803EAE0`, и условия локального флага `[sp,#0x1C]` перед reset `0x0803F74E`. Нужно установить, существует ли достижимая статическая цепочка, оставляющая selector >28 или неинициализированным непосредственно перед writer `0x0803F04C`.
- [x] Исходный HEX не изменён; runtime значение `0x20014960` на устройстве всё ещё неизвестно.


### Критическое уточнение причины пустого MSG: режим `bin` (2026-12-17)

- [x] Найдена команда `bin`: строка в Flash `0x080608AC`, command-table callback Thumb `0x0804186D` по `0x0805DCDC`; setter `0x0804186C` принимает 0..3, сохраняет config byte `0x20013E6F` (config base `0x20013C78 + 0x1F7`) и инвалидирует task slots через `0x0804F454`.
- [x] Factory defaults routine `0x08058EB2` задаёт `bin=1`. В MSG event handler `0x0803EBF0` локальная копия этого байта управляет CFG: только `bin==2` проходит к единственному writer `0x0803F04C`; режимы 0/1 уходят к `0x0803F1F2`, режим 3 — в отдельную ветку. Поэтому при фактическом `bin=1` MSG writer недостижим независимо от selector, whitelist, RTC/NMEA event или NDTP state.
- [x] NDTP task handler `0x08043710` подтверждает тот же split: packet builder `0x08034004` вызывается только в режиме `bin==2`; режим 1 выбирает альтернативный task callback `0x08035814`, режим 2 — `0x0803597A`.
- [x] MSG byte `0x20015496` подтверждённо начинается с нуля: конструктор `0x0804CBB0` вызывает `0x0804AF90` с R0=`0x20014EB8`; `0x0804AF90` вызывает zero-fill helper `0x08020F0A` на длину `0x679`, включающую смещение `+0x5DE`. Скан writer-ов обнаружил единственный direct store в поле MSG — `0x0803F04C`.
- [x] Таблица `0x0805C144` содержит 28 кодов сообщений. `0x20002C51` — текущий выбор меню, `0x08053224` копирует его в рабочий selector `0x20014960`. Код 7 («Вызов диспетчера на голосовую связь») mode-dependent: в `bin=3` уходит в специальную ветку, а в `bin=2` может попасть в MSG writer. Не исключать 7 глобально.
- [x] Ранее найденные state0/whitelist/`sel` механизмы остаются корректными для управления NDTP state и selector, но они **не являются универсальной причиной пустого MSG**. Их влияние следует оценивать только после проверки `bin`: при `bin!=2` writer всё равно закрыт.
- [ ] Сравнить `bin` default и MSG writer gate с firmware `ASN_GD32F450_rev95_2025-07-14.hex` (CI run №336), чтобы понять, является ли режим1 изменением относительно старой версии.
- [ ] Установить фактическое `bin` на устройстве. Статический анализ доказывает: если там `bin=1`, поле MSG остаётся нулевым; `bin=2` необходим, но недостаточен — остаются event/state/selector gates. Не менять настройку без подтверждения ожидаемого режима связи.
- [ ] Отдельно доказать runtime owner/dispatch path callback `0x08053224` (таблица `0x0805C624..0x0805C720`): UI family прослежена, но конкретный generic menu caller пока не привязан к этой таблице.
- [x] Исходный HEX не изменён; все выводы получены статическим анализом, фактическое значение `bin` на устройстве пока неизвестно.


### Уточнение selector UI и второго дефекта MSG (2026-12-17)

- [x] Связана selector-copy callback family с реальным меню: `0x0804A4C8` (callback pointer `0x0804A4C9` в descriptor `0x0805C3F4`) передаёт `0x0805C748` в dispatcher. Его list `0x0805C864` содержит пункт «Сообщения диспетчеру»; `0x0805C748+0x08 -> 0x0805C3E4`. В message submenu records `0x0805C614..0x0805C720` parent pointers ведут к nodes `0x0805C320/33C/358/374/390/3E4`; `+0x10` содержит callback `0x08053224`, а `+0x14` — step callbacks для диапазонов message codes 1..28. Таким образом `0x08053224` — UI callback выбранного сообщения, но его generic BLX owner и автоматический вызов перед каждым event не доказаны.
- [x] Разделены два независимых дефекта/условия: `bin!=2` блокирует запись внутреннего MSG byte; при `bin==2` и корректном selector оригинальный NAVSCR formatter `0x08033EF8` всё равно индексирует неправильную RAM base `0x200000F0`. Таблица 28 строк находится во Flash `0x0800F100..0x0800F16F`; отдельный patch script создаёт `_FIXED.hex`, использующий Flash table и fallback для 0/invalid. Оригинальный HEX не перезаписывается.
- [ ] Сверить default и writer gate в `ASN_GD32F450_rev95_2025-07-14.hex` (CI run №336). Для device-side подтверждения нужны фактические `bin` (`0x20013E6F`), MSG byte (`0x20015496`), active selector (`0x20014960`) и menu selection (`0x20002C51`) перед event.


### Межверсионная проверка `bin` (2025 firmware, CI run №340)

- [x] В HEX `ASN_GD32F450_rev95_2025-07-14.hex` найдено то же конфигурационное смещение `+0x1F7`: код читает этот байт и сравнивает с `2` (например, `0x08024454..0x0802445A`, `0x080256DC..0x080256E6`, `0x080372D8..0x080372E2`). Есть также ветви, отдельно проверяющие `3`.
- [x] В старой версии найдены записи в `+0x1F7` от setter/командного обработчика (`0x080363AE`, `0x0804188A`) и ещё один writer `0x0804F216`. Это подтверждает, что `bin`-режим и сравнение с 2 существовали уже в июле 2025.
- [x] По контексту старого writer `0x0804F216` установлено, что этот init-блок записывает `bin=1`; его caller/условие запуска ещё не установлены, поэтому не считать это безусловным factory reset.
- [x] Старый форматтер читает код по `+0x1E0` (`0x08038B4C`, `0x08038D1C`); candidate stores `0x08042250` и `0x0803AD9C` найдены, но base provenance старого writer ещё нужно подтвердить.

### Пакетная межверсионная проверка MSG/bin/transport (CI run №340, 2026-12-17)

- [x] В старом HEX ASN_GD32F450_rev95_2025-07-14.hex найден инициализирующий блок 0x0804F1F6..: movs r6,#1 (0x0804F208), затем strb.w r6,[r4,#0x1F7] (0x0804F216). Этот init-блок явно устанавливает bin=1; роль его caller-а ещё нужно подтвердить, поэтому не утверждать безусловно, что это factory reset для каждого старого устройства.
- [x] В старом HEX также есть setter-запись 0x080363AE и проверки bin==2/bin==3. Схема режимов уже существовала в июле 2025.
- [x] Для 2026 построена причинная цепочка до внутреннего MSG: конструктор обнуляет 0x20015496; единственная прямая запись — 0x0803F04C; к ней проходит только bin==2. Отдельно NDTP task handler вызывает builder 0x08034004 только при bin==2.
- [x] Независимо проверен formatter: оригинальный 0x08033EF8 индексирует таблицу по 0x200000F0, тогда как 28 корректных string pointers находятся во Flash 0x0800F100..0x0800F16F. Отдельный _FIXED.hex собирается и проходит статическую проверку; оригинальный HEX не меняется.
- [x] Подтверждено наличие CIPSEND шаблона и modem dispatcher 0x0804E800. NDTP task handler вызывает builder 0x08034004 и helper 0x08044E24, но alias/передача выходного буфера builder до аргумента CIPSEND не доказаны.
- [x] CI run №340 завершился success; артефакт анализа загружен. Исходный HEX не изменён.
- [ ] Следующий комплексный этап — подтвердить старый init caller, проследить object+0x1B8/helper output до modem queue/CIPSEND, затем сверить с runtime snapshot. Для device-side проверки нужны bin=0x20013E6F, MSG=0x20015496, selector=0x20014960, menu selection=0x20002C51, NDTP state=0x20015472.
### Уточнение после полного просмотра CI run №340

- [x] Старая MSG-структура найдена по formatter provenance: formatter 2025 `0x08038B4C` читает код из `[r4+0x1E0]`; повторное чтение есть в `0x08038D1C`. Это другой layout, поэтому старый offset не `+0x5DE`.
- [x] В старом HEX есть candidate write в `[r1+0x1E0]` на `0x08042250`; также `0x0803AD9C` выполняет `strd` в `[r0+0x1E0]`, но пока не доказано, что это тот же NDTP object. Считать `0x08042250` кандидатом writer-а до установления base provenance.
- [x] Связь NDTP builder с транспортным объектом 2026 подтверждена на уровне общего object base: builder `0x08034004` строит запись с начала `object+0x1B8`; owner/state-machine использует `object+0x1BA` как payload pointer и сохраняет пару pointer/length в `object+0x1A4/+0x1A8` (`0x0804E300..0x0804E320`), затем формирует `AT+CIPSEND` с length из `object+0x1A8` (`0x0804E324..0x0804E330`). Это доказывает регистрацию builder buffer в send descriptor и CIPSEND length setup; физический UART TX completion/server receipt остаётся runtime-вопросом.
- [ ] Не установлен caller старого init-блока `0x0804F1F6`; подтверждено только само присваивание `1`.
- [ ] Для окончательной диагностики конкретного устройства остаётся runtime snapshot пяти полей; статический анализ не может узнать текущее сохранённое значение bin или серверный результат.

### Единый end-to-end аудит (добавлен в CI одним прогоном)

- [x] В workflow добавлен единый `audit_msg_end_to_end.py`: за один запуск проверяет старый init caller/xrefs/raw pointers, старый `+0x1E0` layout и candidate writer, возможную базу старого NDTP, старые bin-ветви, все новые descriptor offsets `+0x1A4/+0x1A8/+0x1AC`, modem dispatcher call sites и строки протокола.
- [ ] По результату единого отчёта `firmware-analysis/end-to-end-audit.md` закрыть только те старые base/caller связи, которые подтвердятся реальными xrefs; не подменять отсутствие xref гипотезой.
- [ ] Остаточная граница: доказать downstream потребление payload pointer `object+0x1A4` в callback/socket/DMA и отдельно проверить UART/modem/server runtime.


### Рабочая модель по наблюдению пользователя: TIME mode и содержимое пакета (2026-12-18)

- [x] Зафиксировано наблюдение пользователя (это device/server runtime observation, не вывод из HEX): при TIME mode **0 и 3** на сервер приходит непустой пакет, но сервер не может расшифровать сообщение; при TIME mode **1, 2, 4, 5, 6 и 7** на сервер приходит пустой пакет.
- [x] Это наблюдение принято как основная модель дальнейшего расследования. Разделять два симптома: (A) modes 0/3 — payload присутствует, но имеет неверную структуру/содержимое/кодировку; (B) modes 1/2/4/5/6/7 — payload пустой.
- [x] Статическая TIME-mode картина, уже подтверждённая ранее: config byte = 0x2001404E; modes 0/3 выбирают альтернативный NMEA event-mask path, а modes 1/2/4..7 — RTC change/pending-event path. NMEA callback path требует валидности данных и нужных RMC/GGA mask/state gates; RTC path зависит от изменения RTC value и pending flag. Эти ветви — event routing, сами по себе не доказывают payload formatting.
- [x] Важно не смешивать TIME mode с отдельным config `bin`: builder/task gate зависит от `bin==2`; TIME mode выбирает ветвь обработки времени/событий. Нужно исследовать взаимодействие обоих gates, не считать один параметр алиасом другого.
- [x] Actions run #352 / ID `50319456139`, commit `93e747e934d6035f9037c89b09cf3212b9d20bcf`, завершился success; artifact ID `17237256587`. Включает обновлённый `modem-parser-and-tx-candidates.md`, `send-descriptor-consumers.md`, `ndtp-bulk-copy-trace.md`, `ndtp-msg-writers.md`. Исходный HEX не изменён.
- [ ] Следующий шаг: целенаправленно сравнить CFG/dataflow для TIME mode 0/3 и modes 1/2/4..7 до входов NDTP builder `0x08034004` и владельца send descriptor `0x0804E2F0`. Установить, какие именно source fields/bytes попадают в payload pointer `object+0x1BA`, кто и когда заполняет диапазон `object+0x1B8`, и какой length уходит в `AT+CIPSEND`. Отдельно проверить, не отправляет ли ветка 0/3 неинициализированные/неверно упакованные поля, а ветка остальных режимов — нулевую длину либо указатель на очищенный буфер.
- [ ] Не менять исходный HEX. Не объявлять формат или фактический UART TX доказанным без точной dataflow цепочки; серверное получение/расшифровка подтверждается только наблюдением пользователя.

### Проверка send-descriptor gate и новый TIME-mode trace (2026-12-18)

- [x] По успешному artifact run #352 (`50319456139`) уточнён участок owner `0x0804E2F0`: сначала проверяется `object+0x60` state byte == 3; вызывается NDTP task handler `0x08043710`; затем проверяется `object+0x60` byte at +1 == 1. Только после этого читается halfword length из `object+0x1B8`, формируется payload pointer `object+0x1BA`, и пара pointer/length записывается в descriptor `object+0x1A4/+0x1A8` (`0x0804E308`). Затем читается descriptor length и передаётся в AT dispatcher `0x0804E800` через CIPSEND setup (`0x0804E320..0x0804E330`).
- [x] Следствие: пустой payload потенциально может возникать не только из-за нулевого builder output, но и из-за owner-state gate (`object+0x60`, byte 0/1), который определяет, будет ли descriptor зарегистрирован и отправка инициирована. Это новая конкретная развилка для дальнейшего сравнения режимов.
- [x] Bulk-copy trace run #352 показывает constructor `0x0804AF98` очищает весь NDTP object range `0x20014EB8..0x200155B7` (size `0x679`, fill 0); это ожидаемая инициализация, но также означает, что если последующее заполнение не сработало, payload memory остаётся нулевой.
- [x] Добавлен `firmware-analysis/trace_time_mode_payload_paths.py`, commit `be99e950e52a57a2d5a0ab4c25574d7cf2b49176`; workflow обновлён commit `dfbfe180b129adf1c42f01ba170f4ba04161dcef`. Actions run #353 / ID `50321063386` создан и на момент записи ожидает runner (queued). Исходный HEX не изменён.
- [ ] После run #353 сопоставить TIME predicates/event callbacks с state machine `0x0804D190` и builder `0x08034004`; установить, какой gate не проходит в modes 1/2/4..7, и почему modes 0/3 всё же дают невалидные байты. Не путать отсутствие descriptor registration с CIPSEND нулевой длиной: проверить оба сценария отдельно.

### Результаты TIME-mode → NDTP trace (CI run #353, 2026-12-18)

- [x] Run #353 (`50321075624`) успешно выполнил `trace_time_mode_payload_paths.py`; отчёт напечатан в job log. Глобально декодировано 129 716 Thumb-инструкций. Artifact содержит прежние 33 файла; новый отчёт пока доступен в job log (не добавлен в список upload-artifact paths).
- [x] Подтверждено: `0x08039B5C` читает TIME mode из `0x2001404E`. При mode 0 или 3 ветвится сразу на `0x08039CCC`; остальные значения идут по основной ветви, которая обнуляет несколько полей RAM и выполняет серию вызовов. Это доказывает различие RTC detector path, но само по себе ещё не доказывает причину empty payload.
- [x] `0x08039F84` вычисляет предикат по TIME mode: `mode & 0xFC`, затем `-4`, `CLZ`, `LSR #5`; он вызывается из `0x0804CE9C`, `0x0804DDE8`, `0x0804DE52`. `0x08039FA0` — отдельная bitmask helper, расположенная сразу после `0x08039F9E`; в первом отчёте она не была найдена как отдельный direct-call target.
- [x] Builder `0x08034004` имеет единственный найденный direct caller `0x080437AE` в обработчике `0x08043710`. Builder получает объект и индекс слота; вычисляет slot record по `index * 40`, читает селектор записи `slot+0x604` (либо `+0x606` при отрицательном значении), MSG byte `object+0x5DE`, и другие поля; затем вызывает `0x08033F70` с `R0=object+0x1B8`, после чего `0x08033E50` с `R0=object+0x1B8`, `R1=slot+0x5EC`.
- [x] В `0x08043710` builder call `0x080437AE` достигается только при конкретной ветке: `r5 <= 2`, `object+0x60` slot-state checks, event/global byte `0x200141F7 == 2`; обработчик выставляет state byte и вызывает builder. Значит глобальный event selector/state — отдельный gate между TIME-событием и заполнением пакета.
- [x] Важная коррекция: отсутствие direct caller у helper `0x0804F492` не опровергает NMEA путь — предыдущие сведения о callback/indirect dispatch остаются актуальны. Нельзя делать выводы только по direct xrefs.
- [x] Добавлен следующий анализатор `trace_ndtp_builder_callees_time_branches.py` (commit `4d7f608250803399b41bf6db0599e2bc6c22fa11`), workflow включён commit `677174573a1c9299b812c23cae4495626c2c2ef8`. Он декодирует `0x08033F70`, `0x08033E30`, `0x08033DB0`, `0x08033E50`, `0x08033E8C`, `0x08033F78`, `0x08035AE8`, продолжение `0x08039CCC` и полный task handler.
- [ ] Следующий шаг: проверить точные записи в `object+0x1B8`/длину в helper-ах builder, проследить источник `0x200141F7`, а затем определить, какие условия блокируют ветку builder в режимах 1/2/4..7 и какие поля дают malformed payload в 0/3. Исходный HEX не менялся.


### Разбор builder callees и исправление адреса event-selector (CI run #355, 2026-12-18)

- [x] Run #355 / ID `50323526657` завершился success; job `155232307081`, commit workflow `677174573a1c9299b812c23cae4495626c2c2ef8`, artifact `17237389457`. Исходный HEX не изменён.
- [x] Уточнена семантика `0x08033F70`: это только `strh 0, [r0]` — обнуление 16-битной длины буфера, а не самостоятельный formatter. В `0x08034004` этот helper вызывается с `R0=object+0x1B8`; затем `0x08033E50` добавляет служебную запись (15 байт, обновляя length), после чего builder выбирает ветку по signed halfword `slot+0x604` / `+0x606`. Следовательно, нулевая длина после builder требует анализа конкретной selector-ветки и последующих append helpers, а не только факта вызова reset helper.
- [x] Append primitive `0x08033E30` пишет поля записи в буфер по текущему offset и увеличивает 16-bit offset на 10; `0x08033E50` пишет служебный шаблон и увеличивает offset на 15. `0x08033DB0` добавляет финальные поля из глобальных структур и увеличивает offset на 16. Builder `0x08034004` читает MSG byte `object+0x5DE` (R0 сохраняется в stack), selector `slot+0x604/+0x606`, slot data `+0x5E0/+0x5E4/+0x5EC`, object fields `+0x658/+0x65C`; далее ветвится по selector values (в частности 0, 1, 0x66, 0xAC, 0xB1, 0xBA, 0xD3 и диапазону 0xAC..0xB9). Полная таблица ветвей требует отдельной семантической разметки.
- [x] В task handler `0x08043710` выяснено, что индекс слота `r5` имеет отдельные ветви: 0..2 могут вызвать `0x08034004` только после slot state / event selector gates; индекс 3 при подходящем state форматирует строку прямо в `object+0x1BA` через `0x08044E24` и `0x08020630`, затем сохраняет результат длины в `object+0x1B8`; индекс 4 вызывает `0x08035AE8`. Эти ветви нельзя считать одним builder path.
- [x] **Исправление предыдущей записи PLAN:** глобальный байт, читаемый handler по `[r6,#0x1F7]`, при доказанном `r6=0x20013C78` находится по адресу **`0x20013E6F`**, а не `0x200141F7`. Предыдущая запись о `0x200141F7 == 2` была ошибочной и не должна использоваться как факт. Xref table показывает чтения `0x20013E6F` в нескольких местах и две записи: `0x0804188A` и `0x08058EB2`. В handler `0x080418AE` байт формируется из результата `0x08020B14` с проверкой `value & 0xFC`, записывается в `0x20013E6F`, затем вызывается notify helper `0x0802BDA4` и `0x0804F454` с NDTP object `0x20014EB8`. Требуется проследить второй writer и назначение значений 0..3.
- [x] TIME mode 0/3 continuation: `0x08039B7A` и `0x08039B7C` обнуляют поля по `0x2001E274` и `0x2001E272`, после чего branch на `0x08039CCC` выполняет epilogue и возвращается. Значит, mode 0/3 действительно обходят RTC main branch в этой функции; сама эта ветка не формирует payload. Другой NMEA/event route должен быть связан с отправкой через callback/dispatcher отдельно.
- [ ] Следующий шаг: разобрать writer `0x08058EB2` и все readers `0x20013E6F`, сопоставить значения 0..3 с callback install / handler branches; завершить разметку selector switch в `0x08034004` и проверить, какой именно path для наблюдаемых TIME modes формирует длину. Отдельно проверить, когда owner `0x0804E2F0` видит state byte +1 == 1 и регистрирует descriptor.
- [ ] Добавить `ndtp-builder-callees-and-time-branches.md` в upload-artifact paths, чтобы следующие результаты не терялись в логах. Исходный HEX не менять.

- [x] Дополнительная проверка xref-таблицы подтвердила адрес: раздел selector-event-global-xrefs.md прямо называет 0x20013E6F как NDTP callback install mode companion; 0x200141F7 в таблице не обнаружен. Два static writer xref: 0x0804188A и 0x08058EB2; 14 reader xrefs, включая task handler 0x08043752, 0x08043866, 0x080438EE. Primary writer 0x0804186C получает значение через 0x08020B14, обнуляет его, если value & 0xFC != 0, иначе сохраняет исходное значение; затем пишет byte и вызывает notification helper. Значение семантически пока не расшифровано.
- [x] Добавлен firmware-analysis/trace_ndtp_event_selector_writers.py (commit a36b3c209ec76022988d2a9cbe31aa184ce0aa4d) для декодирования обоих writers и ключевых readers; workflow включает его (commit 40c47b17a6696005540058d060ea1740fc1e70b8). В artifact paths также включены TIME/builder reports. Ожидается новый CI run.


### Исправление CI failure в event-selector trace

- [x] Run '503 26240762' (commit workflow 40c47b17a6696005540058d060ea1740fc1e70b8) упал только на шаге `Trace NDTP event-selector writers and readers`; все предыдущие 37 шагов, включая TIME-mode и builder traces, завершились успешно. Причина: скрипт обращался к `x.operands` для Capstone SKIPDATA псевдоинструкций, что вызывает `CsError: CS_ERR_SKIPDATA`.
- [x] Исправлено: `trace_ndtp_event_selector_writers.py` теперь пропускает `.byte/.word/.hword` и инструкции без ID до чтения operands. Fix commit `a393cfd8b9c941fd74968a805c1c2e8f52f0fdfd`. Это ошибка анализатора, не прошивки и не HEX.
- [ ] Проверить новый Actions run от fix commit; после успеха забрать event-selector report из artifact и продолжить анализ writer/readers. Оригинальный HEX не менялся.

- [x] Повторная проверка run #361 (50328298896) показала, что первый guard был неполным: тот же шаг падал в `trace_ndtp_event_selector_writers.py` на обращении к operands SKIPDATA в другом цикле (строка 72); run #360 также падал в том же шаге (строка 57). Логи обоих запусков подтверждают `CsError: CS_ERR_SKIPDATA`. Остальные 37 аналитических шагов обоих запусков успешны.
- [x] Добавлен единый `safe_operands()` с обработкой `CsError` и заменены обращения к operands во всех трёх циклах скрипта. Коммит: `398325c8fa7a6c9daca9b58ebf0077752e034aa4`. Ожидается автоматический CI run от этого коммита; исправление пока не считать подтверждённым до зелёного запуска.

- [x] Run #362 (50332505386) завершился failure на шаге 38. Причина уже не CS_ERR_SKIPDATA, а моя ошибка при автоматической замене строки helper: в файл попал буквальный `\n` внутри f-string, из-за чего Python выдал `SyntaxError: unterminated f-string literal` на строке 31. Исправлено коммитом `73408e81d8b3f4a652835a00b01ad5d0d7f5ea2e`: helper записан отдельными строками, все три цикла обращаются к `safe_operands(x)`; прямое обращение к `x.operands` осталось только внутри helper под `try/except CsError`. Ожидается CI run; успех ещё не подтверждён.


### CI #363 passed; event-selector report reviewed (2026-12-19)

- [x] Run #363 / ID `50353931629` завершился `success` (job `compare`, ID `155338144320`) на commit `73408e81d8b3f4a652835a00b01ad5d0d7f5ea2e`. Исправление `safe_operands()` подтверждено CI; все шаги job прошли без failure/cancelled.
- [x] Скачан artifact `gd32f450-analysis-report` (ID `17253550366`, SHA-256 `b436bf29ab57ef93641487baa5942eabae493b59de4aa54590de2389cf6f381f`). Внутри 36 файлов, включая `ndtp-event-selector-writers.md`, `ndtp-builder-callees-and-time-branches.md`, `time-mode-payload-paths.md`.
- [x] Новый отчёт подтвердил адрес selector byte: `0x20013E6F = 0x20013C78 + 0x1F7`. Второй writer `0x08058EB2` входит в инициализацию объекта по базе `0x20013C78` и явно записывает значение `1` в selector byte; затем инициализирует соседние поля (в частности offsets `0x00..0x1C`, `0x58`, `0x350`). Это дополнительный writer, не эквивалентный конфигурационному writer `0x0804188A`. Семантика значений 0..3 пока не установлена.
- [x] В task handler `0x08043710` selector byte читается в `0x08043752`; при slot index 0..2 дальнейший builder path различает selector==3, selector==2 и остальные значения. Ветка selector==2 вызывает `0x08034004` после записи task-state byte; selector==3 уходит в callback `0x0802C602`. Это статическая структура кода, не доказательство выполнения конкретной ветки на устройстве.
- [ ] Следующий шаг: разобрать таблицы `0x0805D034` (используется signed reader при selector<=3) и callback table targets для selector 0..3; сопоставить все readers с режимами TIME и с observed empty/non-empty server packets. Отдельно продолжить разбор selector switch внутри `0x08034004` и owner gate `0x0804E2F0` (state byte +1 == 1).
- Исходный HEX не изменялся. Результаты CI подтверждают корректность аналитического скрипта, но не подтверждают runtime UART TX или приём/декодирование пакета сервером.


### Selector dispatch table trace added (2026-12-19)

- [x] По отчёту run #363 уточнено: signed reader `0x0802485C` при несовпадении счётчика/значения читает signed selector byte `0x20013E6F`; для значений 0..3 загружает соответствующий word из таблицы `0x0805D034 + selector*4`, иначе использует fallback `ip=1`. Второй reader `0x080423C6` делает аналогичную bounds check и загружает из той же таблицы. Это указывает на общую таблицу поведения, но её элементы нельзя называть callback-ами до декодирования raw words и последующего control-flow.
- [x] Добавлен скрипт `firmware-analysis/trace_ndtp_selector_dispatch_table.py` (commit `07018bce13f4088a975e894723e3bf72b69ebd8d`). Он извлекает 4 указателя таблицы `0x0805D034`, строит CFG для непустых целей и исследует функции `0x0802C602`, `0x0802C596`, установленные slot callbacks `0x0803DE8E/0x0803DF0E/0x08036588` и reader `0x080423C6`.
- [x] Workflow обновлён: добавлен отдельный шаг `Decode NDTP selector dispatch table and callback targets` и включение отчёта `ndtp-selector-dispatch-table.md` в artifact (commit `fa1b2da9a194db0b2d6f4e8f277aa3d3a2b6a6c2`).
- [ ] Run #364 (ID `50457427606`, commit script) и #365 (ID `50457433715`, commit workflow) были queued на момент обновления; проверить #365, поскольку только он гарантированно включает новый шаг и artifact path. Не считать трассировку подтверждённой до успешного CI и чтения нового отчёта.
- [ ] После отчёта сопоставить значения selector 0..3 с таблицей, callback-ами и TIME runtime observations; отдельной проверкой установить, какие пути действительно заполняют `object+0x1B8` и проходят owner descriptor gate.
- Исходный HEX остаётся read-only. Статический анализ не доказывает runtime UART TX и серверный decode.


### Correction after decoding selector table (2026-12-19)

- [x] Run #365 (ID `50457433715`) completed `success`; artifact ID `17297394305` downloaded and report `ndtp-selector-dispatch-table.md` inspected.
- [x] **Correction to prior analysis:** table `0x0805D034` is not a callback-pointer table. Its four 32-bit entries are scalar thresholds: selector 0 = `0x14` (20), selector 1 = `0x0A` (10), selector 2 = 1, selector 3 = 1. The previous report's CFG attempts at addresses `0x14` and `0x0A` were meaningless and must not be used as evidence of callbacks. This corrects the interpretation recorded in the previous PLAN section.
- [x] Reader `0x080423C6` loads signed selector byte `0x20013E6F`, selects threshold from `0x0805D034 + selector*4` for 0..3 (fallback threshold 1), computes ring-buffer available count from indices at `base+0x0A` and global `0x2001795E` / current index `base+8`, then returns boolean `count >= threshold`. This is a buffer-readiness predicate, not a callback dispatcher.
- [x] Reader `0x0802485C` uses the same threshold table in its ring-buffer count check, then updates the selected buffer index. It also has a separate TBB jump table that chooses an increment amount; its case map is being decoded independently and must not be conflated with `0x0805D034`.
- [x] Corrected `firmware-analysis/trace_ndtp_selector_dispatch_table.py` in commit `12a66213c5d2b92a8645b2d477352890b40654f6`: output now explicitly labels scalar thresholds, scans indexed references, and decodes the separate TBB bytes. Previous CFG/function-pointer interpretation removed.
- [ ] Verify CI run triggered by commit `12a6621...`; inspect corrected artifact report and TBB mapping. Next trace all callsites of readers `0x0802485C` and `0x080423C6`, recover caller object/index provenance, and connect threshold readiness to NDTP task scheduling and observed empty/non-empty packet split. Keep TIME mode byte `0x2001404E` separate from selector byte `0x20013E6F`.
- Original HEX remains read-only. Static buffer-readiness analysis does not prove runtime UART TX or server decoding.


### Trace callsites of selector threshold readers (2026-12-19)

- [x] Added `firmware-analysis/trace_selector_threshold_callers.py` (commit `6d496985f6866fc64d0a0c744d3b734f8dd9244c`). It finds direct BL callsites of `0x0802485C` and `0x080423C6` and records argument setup windows.
- [x] Added workflow step and artifact path `selector-threshold-callers.md` (commit `9dceec8e77cafd742bcf710658523c31b2614232`).
- [ ] Run #366 (ID `50462480887`, selector scalar-table correction) and the workflow run triggered by commit `9dceec8...` must both pass; inspect both reports. Do not mark the new caller trace validated until its own run succeeds.
- [ ] Use caller windows to identify which ring buffers are checked/advanced and whether those are part of NDTP task scheduling. Then trace the configuration writer and initialization values for selector byte `0x20013E6F`; keep it distinct from TIME mode `0x2001404E`.
- The threshold table is confirmed as scalar values 20, 10, 1, 1; it is not a function-pointer table. Earlier callback interpretation is withdrawn. Original HEX read-only; static analysis does not prove runtime UART TX/server decode.


### Правило отладки и CI: только целевая проверка (обязательное) — 2026-12-19

- [x] Зафиксировано требование: на этапе разработки/отладки запускать и анализировать **только проверку, относящуюся к изменённому файлу, функции или гипотезе**. Не запускать полную сборку/полный firmware-analysis workflow после каждого небольшого исправления.
- [x] Полный прогон всех проверок, сборок и сравнений выполнять **один раз на финальном этапе**, когда локальные целевые проверки завершены и изменения готовы к итоговой валидации.
- [ ] Перед каждым следующим изменением сначала определить минимальную достаточную проверку (например, syntax/compile конкретного Python-скрипта, запуск только этого скрипта на неизменном HEX, проверка конкретного отчёта). Если нужна GitHub Actions проверка — использовать отдельный targeted job/workflow, не запускать остальные этапы.
- [ ] Не добавлять новые диагностические шаги в общий workflow без необходимости. Не делать коммиты только ради повторного запуска полного анализа.
- [ ] Существующие широкие прогоны #366–#368 считать уже запущенными; не инициировать повторные полные прогоны ради отладки. Дальше проверять только результаты относящиеся к текущей задаче.
- [ ] На финальном этапе выполнить полный workflow целиком и сохранить его итоговый отчёт.

Это правило имеет приоритет над прежней привычкой запускать полный workflow на каждый коммит. Исходный HEX по-прежнему read-only.


### Проверка callsite threshold readers — run #368 (2026-12-19)

- [x] Run #366 (ID `50462480887`), #367 (ID `50462506586`) и #368 (ID `50462511852`) завершились `success`; в каждом job `compare` нет failed/cancelled steps. #368 включает targeted caller trace step и artifact `gd32f450-analysis-report` (ID `17299483124`).
- [x] Из stdout отчёта `selector-threshold-callers.md` подтверждены единственные найденные прямые BL callsites: `0x0803DEDC -> 0x0802485C` и `0x080438C4 -> 0x080423C6`.
- [x] Для `0x0802485C`: caller проверяет `[R4+0x60]` state byte +1 == 5; затем передаёт `R0 = *(R4+0x64)` (индекс). После вызова использует тот же индекс для адреса `R4 + index*40` и обновляет поля записи `+0x5EC`, `+0x5F6`, `+0x5F8`. Это подтверждает, что функция участвует в обновлении индексированной записи/очереди объекта, но пока не устанавливает, что это payload buffer.
- [x] Для `0x080423C6`: callsite `0x080438C4` непосредственно передаёт `R0=R5`. Возвращённый boolean используется вместе с условием `(IP & 0x3F)-1 <= 1`; false ведёт к `0x080437BE`, true продолжает путь через `0x08051C92`. R5 provenance ещё не восстановлен, поэтому базу проверяемого ring buffer и его связь с NDTP payload пока не утверждать.
- [ ] Следующая целевая задача: восстановить происхождение R5 на входе callsite `0x080438C4` (включая prologue/function entry `0x08043710`, все записи R5 и stack spill/reload), затем сопоставить указатель с объектом/структурой и reader `0x080423C6`.
- [ ] Для первого callsite установить, кто вызывает helper `0x0803DEC8` и что означает state byte +1 == 5; не переименовывать буфер в payload до доказательства.
- Run #368 зелёный, но это был ранее запущенный широкий workflow; **не запускать его повторно**. Следующий анализ/проверка должны быть только targeted, как предписывает правило выше. Оригинальный HEX read-only; CI success не доказывает runtime UART TX или server receipt/decode.


### Уточнение семантики R5 и адресации reader 0x080423C6 (2026-12-19)

- [x] По полному disassembly reader `0x080423C6` уточнено: входной R0 — **не указатель на буфер**, а индекс. Инструкция `add.w r0, r2, r0, lsl #1` при `r2=0x20013C78` вычисляет адрес `0x20013C78 + 2*index`; затем `ldrh [r0,#0x0A]` читает halfword по адресу `0x20013C82 + 2*index`, а `ldrh [r2,#8]` читает общий halfword по адресу `0x20013C80`.
- [x] Следовательно, на callsite `0x080438C4` `R5` передаётся как индекс в массив/таблицу halfword-счётчиков, а не как адрес ring-buffer base. Ранее сформулированная задача «восстановить указатель R5» была неверной; заменить её на восстановление **происхождения значения индекса R5** и семантики элемента `0x20013C82 + 2*R5`.
- [x] Reader по-прежнему использует selector byte `0x20013E6F` для выбора порога 20/10/1/1 и сравнивает разницу индексов с этим порогом. Точный смысл индекса (task/channel/slot) и его связь с TIME mode ещё нужно доказать.
- [ ] Следующий targeted шаг: проследить, где `R5` устанавливается в функции `0x08043710` до `0x080438C4`, и сопоставить вычисляемый индекс с полем `R4+0x64` из callsite `0x0803DEDC`. Не запускать полный workflow; HEX read-only.


### Подтверждена общая индексируемая очередь счётчиков для обоих readers (run #368)

- [x] Сопоставление disassembly `0x0802485C` и `0x080423C6` показало одинаковую адресацию: оба получают индекс в R0 и обращаются к halfword-счётчику по `0x20013C82 + 2*index`; общий текущий индекс находится по `0x20013C80`, размер/граница кольца читается из `0x2001795E`.
- [x] `0x0802485C` — не просто обновление произвольного поля объекта: он проверяет отставание per-index halfword-счётчика от общего индекса, выбирает порог/шаг по selector `0x20013E6F` и при достаточном количестве накопленных элементов продвигает per-index счётчик с wrap-around по общей границе. Шаги по TBB: selector 0 -> 20, 1 -> 10, 2 -> 1, 3 -> 1. Это совпадает со scalar threshold table `0x0805D034`.
- [x] `0x080423C6` читает тот же per-index halfword-счётчик и возвращает boolean: доступное количество элементов >= выбранного порога. Таким образом, две функции образуют пару «проверка готовности / продвижение per-index read cursor» для общей кольцевой структуры; это более точное описание, чем прежнее «разные ring-buffer pointers».
- [ ] Следующий targeted шаг: установить семантику index (какой slot/task/channel) в обоих callers и найти writer общего индекса `0x20013C80` и capacity `0x2001795E`. Только после этого связывать очередь с NDTP payload или TIME mode. Не запускать полный workflow; исходный HEX read-only.


### Связь NDTP object slot index с общей кольцевой очередью (2026-12-19)

- [x] В начале handler `0x08043710`: `R4=R0` (NDTP object), `R5=byte [R0+0x64]` (`0x08043716..0x08043718`). Значит `R5` — поле индекса/слота NDTP object, не указатель.
- [x] Этот же `R5` масштабируется как индекс таблицы записей с шагом 40 (`0x08043764..0x0804376C`) и используется в проверке общей кольцевой очереди: `mov r0,r5; bl 0x080423C6` (`0x080438C2..0x080438C4`). Результат gating-ит продолжение пути через `0x08051C92` (`0x080438CE..0x080438D4`).
- [x] Handler использует callback pointer из `[state+8]` (`0x08043734..0x0804373A`). В одном из путей записывает туда Thumb pointer `0x0803DEC9` (`0x080438E0..0x080438E8`), после чего переводит state byte в 1. Callback entry `0x0803DEC8` требует state byte +1 == 5, читает тот же `object+0x64` и вызывает `0x0802485C` (`0x0803DED0..0x0803DEDC`). Это связывает readiness predicate и cursor updater с одним и тем же NDTP slot index.
- [x] `0x0803DEC8` после updater обновляет per-slot object counters/fields `+0x5EC`, `+0x5F6`, `+0x5F8` в записи `object + index*40` (`0x0803DEE0..0x0803DF06`).
- [ ] Семантика индекса: пока доказано, что это NDTP object slot/channel index (ограниченные ветки handler сравнивают значения 0..4; значения 0..2 идут к NDTP builder, 3/4 — отдельные ветки). Не называть его конкретным физическим UART/GNSS каналом без дополнительных данных.
- [ ] Следующий targeted шаг — найти producer/writer общего write index `0x20013C80` и capacity `0x2001795E`, а также инициализацию per-slot cursors `0x20013C82+2*i`. Не запускать общий workflow. Для этой проверки нужен отдельный targeted анализатор/изолированная проверка; исходный HEX read-only.
