# Причина пустого NDTP MSG — актуальная статическая трассировка (2026-12-16)

## Адреса и установленный writer

- NDTP object base: `0x20014EB8`.
- MSG byte: `NDTP+0x5DE = 0x20015496`.
- Builder `0x08034004` читает MSG в `0x08034032` как `LDRB R0,[R5,#0x5DE]`.
- Реальный writer — `0x0803F04C: STRB.W R0,[R8,#0x5DE]`. В reachable CFG до store R8 переопределён на NDTP base: `MOVW` в `0x0803EE80`, `MOVT` в `0x0803EE94`; значит, destination — именно `0x20015496`. Ранее ошибочно приписывали store event object `0x2001DF58`; эта атрибуция исправлена.
- Инициализатор `0x0804AF98` очищает NDTP object от base длиной `0x679`, поэтому MSG изначально нулевой. Если writer пропускается, builder видит пустое поле.

## Условия, при которых writer выполняется

1. Event routine `0x0803EBF0` проверяет NDTP state `+0x5BA` в `0x0803EAFE`. При нуле уходит на раннюю ветку `0x0803EB4C`, задаёт selector 7 и возвращается до MSG store.
2. Если state ненулевой, routine читает selector `0x20014960` в `0x0803F018`. Проверка `CMP R0,#28` / `BHI 0x0803F0D0` в `0x0803F01A/0x0803F01C` пропускает store при selector 29..255. Допустимая ветка записывает selector в NDTP+0x5DE в `0x0803F04C` и увеличивает счётчик object+0x658.
3. Sentinel 30 может быть установлен consumer `0x0802C7D4` при global flag `0x20017A68` и state `+0x5BA<=1`; статический caller/reachability этого consumer пока не доказаны.
4. Sentinel 31 устанавливается в event routine при `0x2001EFD1==1`. Но прежняя гипотеза о штатном trigger была ошибочной: `0x0802C8CC` вызывает setter EFD1 только при bit7 byte `0x20013C8D`, тогда как startup `0x08058EBC` записывает туда `1` (bit0, bit7=0). Другой прямой byte writer этого trigger flag не найден. Не считать sentinel-31 причиной без доказательства изменения bit7 через alias/config.

## Подтверждённые пути, оставляющие NDTP state нулевым

- Command handlers `NO DIALTONE`, `NO ANSWER`, `BUSY`, `NO CARRIER` (entry `0x0804AFB4`) безусловно пишут 0 в NDTP+0x5BA в `0x0804AFBA`.
- Handler `MISSED_CALL` (`0x0804CBA4`) пишет 0 в NDTP+0x5BA в `0x0804CBAA`.
- Timeout path `0x0804D000` при превышении NDTP+0x178 > 9 сбрасывает +0x5BA в `0x0804D034`; state-machine cleanup также сбрасывает +0x5BA в `0x0804D2C0` и `0x0804D4EA`.
- RING handler `0x0804B374` проверяет три phone records. Он считает только записи, где `(pst & 0xFE)==2` и pnum string непустая. Если нет ни одной такой записи и config `ic != 0`, он ставит timer и переводит +0x5BA из 0 в 1 (`0x0804B3CC`). Если существует хотя бы одна активная непустая запись, generic RING activation подавляется.
- CLIP handler (`0x08042744`) активирует +0x5BA=1 только при совпадении входящего нормализованного Caller ID с активным pnum и включённом `ic`. При активной непустой whitelist записи, но несовпадающем номере, CLIP не активирует state, а RING handler подавляет generic activation. Это полностью статически прослеженная конфигурационная причина, по которой +0x5BA остаётся 0 и MSG writer не достигается.
- Incoming CLIP нормализуется helper `0x080502CC`: добавляется leading `+`, если его не было. Config handler `pnum%d` (`0x0805020E`) копирует сохранённую строку без такой нормализации; сравнение выполняется на 15 байтах. Поэтому pnum должен совпадать с нормализованным CLIP, включая leading `+`.
- Config key `ic` обрабатывается handler `0x08041A94` и может быть 0..2; startup default — 1. При `ic=0` и CLIP, и generic RING не активируют NDTP state.
- Пустой pnum при активном pst не совпадает с CLIP, но RING handler не считает такую запись активной для suppression, поскольку сначала проверяет длину pnum. Не трактовать пустой pnum как безусловный блок всех входящих вызовов.

## Что уже исключено

- Callback targets из object+0x5C0: `0x0804AC34`, `0x0804AEFC`, `0x0804AF54`, `0x0804AF72`; ни один не пишет в MSG. Последний ограниченно форматирует 20 байт в +0x5CA и заканчивает на +0x5DD.
- Main state callbacks `0x08041678`, `0x08044FBA`, `0x08044FAA`, task-slot callbacks `0x0803DE8E`, `0x0803DF0E`, `0x08036588` и global stream callbacks `0x0802E6E0`, `0x0802E6EC`, `0x08048D08`, `0x08048D1E` в исследованных путях не пересекают MSG.
- Recursive trace 60 modem-command table entries (46 unique handler targets) не обнаружил дополнительных handler stores, пересекающих MSG.
- Bulk-copy trace: кроме полного zero-fill объекта при инициализации, доказанного memcpy/memmove destination, перекрывающего MSG, не найдено.
- Global continuation pointer `0x200160D0` — внутренняя coroutine/state-machine dispatch mechanism; он не является внешним произвольным callback target.
- Firmware HEX не изменялся.

## Текущий вывод и границы доказательства

Самый конкретный конфигурационный путь к пустому MSG — активная непустая whitelist запись `pst%d/pnum%d`, которая не совпадает с входящим нормализованным CLIP: CLIP не выставляет +0x5BA, а RING suppresses generic activation. Независимые причины — modem error response, MISSED_CALL или timeout/state cleanup, которые явно сбрасывают +0x5BA в 0. Также selector 30 может блокировать запись, если sentinel consumer reachable.

Статика доказывает writer, guards и возможные причинные цепочки, но не показывает фактические RAM/config значения и последовательность событий на конкретном устройстве. Для установления именно runtime-причины нужны текущие значения `ic`, `pst0..2`, `pnum0..2`, входящий CLIP/modem response и NDTP+0x5BA непосредственно перед event routine. Не патчировать HEX, пока не установлено, какая ветка срабатывает на устройстве.


## Дополнительная оценка sentinel-30 consumer

- Функция `0x0802C7D4` действительно содержит ветку, которая при `0x20017A68!=0` и NDTP+0x5BA<=1 записывает selector 30 в `0x20014960`.
- Однако dispatch-chain scan не нашёл прямого BL/BLX caller и не нашёл ни одного raw Thumb pointer `0x0802C7D5` во Flash. В отчёте `dispatch-chain-trace.md` это явно отмечено как `no raw occurrence`.
- Поэтому статическая reachability `0x0802C7D4` не подтверждена; считать sentinel30 реальной причиной можно только после обнаружения dynamic RAM callback/descriptor path. Это понижает его приоритет относительно прямо достижимых CLIP/RING, modem-error и timeout state paths.
