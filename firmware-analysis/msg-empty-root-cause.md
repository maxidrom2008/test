# Причина пустого NDTP MSG — актуальная статическая трассировка (2026-12-16)

**Текущий вывод после CFG-аудита:** если фактическое `bin=1` (заводское значение), единственный MSG writer недостижим и поле остаётся нулевым после инициализации. Предыдущие выводы о whitelist/state0 описывают дополнительные ветви состояния, но не являются универсальной причиной пустого MSG.

## Адреса и установленный writer

- NDTP object base: `0x20014EB8`.
- MSG byte: `NDTP+0x5DE = 0x20015496`.
- Builder `0x08034004` читает MSG в `0x08034032` как `LDRB R0,[R5,#0x5DE]`.
- Реальный writer — `0x0803F04C: STRB.W R0,[R8,#0x5DE]`. В reachable CFG до store R8 переопределён на NDTP base: `MOVW` в `0x0803EE80`, `MOVT` в `0x0803EE94`; значит, destination — именно `0x20015496`. Ранее ошибочно приписывали store event object `0x2001DF58`; эта атрибуция исправлена.
- Инициализатор `0x0804AF98` очищает NDTP object от base длиной `0x679`, поэтому MSG изначально нулевой. Если writer пропускается, builder видит пустое поле.

## Условия, при которых writer выполняется

1. Главный цикл `0x08058700` повторяется через ветку `B.W 0x08058700` и в каждом проходе вызывает `0x0803EA34` (`BL 0x0803EA34` в `0x08058742`). Это отдельный state-gate/selector-producer, а не часть MSG writer.
2. `0x0803EA34` читает NDTP+0x5BA в `0x0803EAFE`. Если state равен 0, проходит через `0x0803EB4C`: вызывает `0x0804A14C`, затем записывает selector 7 в `0x20014960` (`STRB` в `0x0803EB5A`). Если state ненулевой, эта ветка не выставляет selector 7; вместо этого устанавливает NDTP+0x664 и обновляет continuation callback.
3. В том же main loop после state-gate вызывается `0x08035A72` (`BL` в `0x08058750`). RTC path вызывает `0x0803EBF0` только если `0x08039DC4` подтверждает TIME mode 0 или 3 и pending flag `0x2001E274` установлен. Отдельный NMEA path из `0x0804F4FC` также tail-branches в `0x0803EBF0` при совпадении event source и подходящей маске NMEA.
4. `0x0803EBF0` — отдельная MSG event routine. Она не читает NDTP+0x5BA непосредственно в своей CFG. Доступ к единственному MSG writer зависит от `bin`: только `bin==2` проходит к `0x0803F04C`; режимы 0/1 и 3 уходят в другие ветви. В режиме 2 значения selector 1..28, включая 7, могут попасть в writer; selector 0 отводится раньше, а 29..255 блокируются сравнением `CMP #28`. В режиме 3 код 7 дополнительно имеет специальную ветку голосовой связи.
5. Реальный store `0x0803F04C` пишет значение selector в `NDTP+0x5DE = 0x20015496` и увеличивает object+0x658. Внутри самой функции writer нет прямой проверки +0x5BA; состояние влияет на него через предшествующий main-loop state gate, который при state=0 принудительно выставляет служебный selector 7.

**Следствие:** если NDTP+0x5BA остаётся 0, main loop постоянно выбирает selector 7, а последующий MSG event handler направляет selector 7 в специальную ветку, не записывающую MSG. Поэтому для записи нужны одновременно: ненулевое NDTP state, selector из диапазона 1..6 или 8..28 и подходящий RTC/NMEA event. Статический анализ подтверждает эту цепочку; конкретная runtime-последовательность на устройстве требует RAM trace.

## Подтверждённые пути, оставляющие NDTP state нулевым

- Command handlers `NO DIALTONE`, `NO ANSWER`, `BUSY`, `NO CARRIER` (entry `0x0804AFB4`) безусловно пишут 0 в NDTP+0x5BA в `0x0804AFBA`.
- Handler `MISSED_CALL` (`0x0804CBA4`) пишет 0 в NDTP+0x5BA в `0x0804CBAA`.
- Timeout path `0x0804D000` при превышении NDTP+0x178 > 9 сбрасывает +0x5BA в `0x0804D034`; state-machine cleanup также сбрасывает +0x5BA в `0x0804D2C0` и `0x0804D4EA`.
- RING handler `0x0804B374` проверяет три phone records. Он считает только записи, где `(pst & 0xFE)==2` и pnum string непустая. Если нет ни одной такой записи и config `ic != 0`, он ставит timer и переводит +0x5BA из 0 в 1 (`0x0804B3CC`). Если существует хотя бы одна активная непустая запись, generic RING activation подавляется.
- CLIP handler (`0x08042744`) активирует +0x5BA=1 только при совпадении входящего нормализованного Caller ID с активным pnum и включённом `ic`. При активной непустой whitelist записи, но несовпадающем номере, CLIP не активирует state, а RING handler подавляет generic activation. Это статически подтверждённая причина, по которой state может остаться 0; однако она не является универсальной причиной пустого MSG и влияет на MSG path только после проверки режима `bin`.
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

Активная непустая whitelist запись `pst%d/pnum%d`, не совпадающая с нормализованным CLIP, может оставить +0x5BA=0; то же возможно при `ic=0`, modem error response, MISSED_CALL или timeout/state cleanup. Это объясняет state0, но не доказывает пустой MSG само по себе: поведение selector7 зависит от `bin`, а writer в любом случае закрыт при `bin!=2`. Selector 30 остаётся отдельной недоказанной гипотезой.

Статика доказывает writer, guards и возможные причинные цепочки, но не показывает фактические RAM/config значения и последовательность событий на конкретном устройстве. Для установления именно runtime-причины нужны текущие значения `ic`, `pst0..2`, `pnum0..2`, входящий CLIP/modem response и NDTP+0x5BA непосредственно перед event routine. Не патчировать HEX, пока не установлено, какая ветка срабатывает на устройстве.


## Дополнительная оценка sentinel-30 consumer

- Функция `0x0802C7D4` действительно содержит ветку, которая при `0x20017A68!=0` и NDTP+0x5BA<=1 записывает selector 30 в `0x20014960`.
- Raw Flash pointer scan не нашёл `0x0802C7D5`, но это оказалось ограничением поиска: callback pointers находятся в сжатом startup RAM image. Декомпрессия блока `0x080628C0 -> 0x20000000` подтвердила `0x0802C7D5` в task slots 0 и 6, поле +0x10; значит, `0x0802C7D4` statically registered and reachable через scheduler.
- Следовательно, selector-30 branch в `0x0802C7D4` является реальным условным путём, если `0x20017A68 != 0` и NDTP state <=1. Сам факт установки `0x20017A68` на устройстве остаётся отдельным runtime-вопросом.

## Уточнение state-3 helper и callback reachability (2026-12-16)

- Helper `0x08054236` действительно использует глобальный NDTP base `0x20014EB8` (он сам формирует base в R0), читает +0x5BA и записывает 3 только при нулевом state. Значение R0, переданное его caller, не является NDTP pointer и helper его перезаписывает.
- Найденные direct tails в helper: `0x0802C84E`, `0x0802C890`, `0x08053672`. Последний находится в pending-zero handler `0x08053654`, который вызывается из `0x0802C8B8`.
- Эти callsites относятся к callback functions `0x0802C7D4` и `0x0802C876`. Последующая декомпрессия main RAM image подтвердила их Thumb pointers `0x0802C7D5` и `0x0802C877` в task slots 0/6: соответственно +0x10 и +0x18. Следовательно, оба callback зарегистрированы; raw Flash scan пропустил их, поскольку указатели хранятся в сжатом RAM initializer. Отдельный scheduler на base `0x200001FC`, stride `0x28`, остаётся независимой callback family.
- Task callback `0x0802C8CC` устанавливается в task slots 8/9 при enable-bit 2 в config bytes `0x20014020/21`; это отдельный EFD1 callback, не state-3 helper. Его регистрация сама по себе не доказывает активацию +0x5BA.
- Отчёт `ndtp-state3-paths.md` и CI run №280 добавляют focused scan state/helper/main-loop/event paths. HEX не менялся.


## Дополнительный main-loop callback path (runs №286–289, 2026-12-16)

- Main-loop helper `0x0805424E` вызывает три callback-dispatch families: `0x08033866`, `0x0802DA3A`, затем `0x08037AB4` для двух slots. Поэтому state-3 callback нельзя оценивать только по 16-slot task table.
- `0x0802DA3A` использует record base `0x200002E4`: если byte `record+0x20` равен нулю, tail-calls function pointer `record+0x14` (`0x200002F8`) с R0=record base. Candidate `0x0802C876` совместим с этим ABI: сохраняет R0, затем читает `record+4` для сравнения с pending event flag `0x20000168`. Если `0x2001409D==7`, он переходит к NDTP state-3 helper `0x08054236`.
- `0x0802D9B0` инициализирует часть record A: вызывает callback at +0, записывает `0x0802D49B` в +0x18; activation path `0x0804A92A` очищает gate +0x20. Ни один из этих статически подтверждённых участков не записывает callback +0x14. Его writer остаётся открытым вопросом.
- `0x08033866` аналогично dispatches callback `0x20000308+0x1C` при нулевом gate `+0x28`. `0x080337DE` использует соседние callback fields +0/+4/+0x0C и writes data +0x20/+0x24. Эти records добавлены в следующий focused scan.
- Двухслотовый scheduler `0x200001FC` также вызывается main loop; +0x14 callbacks `0x20000210/0x20000238` читаются из dispatcher/peripheral handlers, но прямые writers пока не найдены.
- Raw hit `0x0802C877` at `0x08062A7E` alone was ambiguous because it lies inside compressed data. Decompressing the actual startup RAM image confirmed the resulting pointer in task slots 0 and 6 at +0x18; callback registration is proven.
- `0x0802D5B4` получает input-array element 0 `0x20003196` и только для диапазона `0x05DC..0x09C3` записывает mode byte B=7, требуемый callback `0x0802C876` для state-3 path. Upstream source of `0x20003196` не установлен.
- No HEX changes. Более поздний CFG-аудит показал, что основной общий gate пустого MSG — `bin!=2`; прежняя версия о state0/selector7 является только дополнительной условной веткой, а не универсальной причиной. Для подтверждения на устройстве нужен runtime value `bin`.


## Confirmed task-table state-3 callback and `sel` configuration

The main RAM image must be decoded from the boot descriptor at `0x08062760`, not from the separate `0x0800EED4` image. The actual compressed block `0x080628C0 -> 0x20000000` expands to `0x8B8` bytes. Its task table at `0x20000354` contains the state-3 callback Thumb pointer `0x0802C877` in slots 0 and 6, field +0x18. Those records also use `0x0802C7D5` at +0x10. The scheduler prepass `0x08031830` and timed dispatcher `0x0803185C..0x08031920` call these fields according to status bits and counters. Therefore `0x0802C876` is registered and can be invoked; `0x0802C88C` is only its internal epilogue branch to the state-3 helper `0x08054236`.

There are two confirmed state-3 activation conditions in the registered slot callbacks:

1. `0x0802C876` checks mode byte B `0x2001409D == 7`; if true, it branches to `0x08054236`, which sets NDTP `+0x5BA=3` when zero.
2. `0x0802C7D4` calls predicate `0x0804230E`. If that predicate is false, it reads config byte `0x20013E6E` (= config base `0x20013C78 + 0x1F6`): value 2 activates state 3 through `0x08054236`; value 1 writes selector 7 to `0x20014960`. Whether selector 7 is omitted from MSG depends on `bin` mode (it is special in mode 3, but can be written in mode 2).

The command table identifies the setter as `sel`: handler pointer `0x08053155` (code `0x08053154`), with implementation `0x08053124`. It accepts numeric values 0..3, stores the value at `0x20013E6E`, and persists it. Thus the `sel` setting is a concrete configuration variable to inspect: `sel=1` forces the reserved selector-7 branch under the predicate-false path; `sel=2` activates state 3 under that same path. The other route is mode byte B=7, produced by `0x0802D5B4` for input-array element 0 `0x20003196` in `0x05DC..0x09C3`.

This substantially narrows the diagnosis, but does not yet prove the device's current setting. The next required evidence is the persisted/restored `sel` value, `0x2001409D`, pending flag `0x20000168`, NDTP state `0x20015472`, and selector `0x20014960` during the scheduler callback cycle.


## Boot order and the most likely MSG-empty configuration path

The reset loader zero-fills BSS before application initialization. In `0x0804C2E4`, the mode classifier `0x0802F3DA -> 0x0802D5B4` runs **before** persistent config restore `0x08042C94`. Its input is halfword element 0 at `0x20003196`; that address is in the zero-filled BSS range, and no earlier writer has been found. The classifier therefore sees 0 during normal startup and leaves mode byte B `0x2001409D` at its default 0. No second direct caller of the classifier or direct writer to the input element was found.

The persistent config restore copies `0x410` bytes from buffer `0x200031A8` into config base `0x20013C78`. The `sel` byte at offset `+0x1F6` (`0x20013E6E`) is part of this block. If persistent data is invalid, defaults routine `0x08058E98` runs; it does not write `+0x1F6`, so default `sel=0`. The `sel` handler `0x08053124` stores a new value and persists it through `0x0802BDA4`.

The main loop calls the 16-slot scheduler `0x0803185C` before the state/selector gate `0x0803EA34`. Slots 0 and 6 are initialized with hardware pollers `0x08031689` / `0x080316A3` at +0x0C, `0x0802C7D4` at +0x10, and `0x0802C876` at +0x18. The pollers query `0x40021000` with masks `0x1000` and `0x0400`; their boolean return is merged into status byte +5, so callback execution is gated by peripheral status and scheduler counters. The scheduler reaches `0x0802C7D4` early; when mode-B predicate is false (the startup/default mode-B=0 case), this callback consults `sel`:

- `sel=0` or `sel=3`: no state3 activation here. If CLIP/RING whitelist logic also does not activate state1, the following state gate sees state0 and selects reserved selector7.
- `sel=1`: callback writes selector7 directly.
- `sel=2`: callback calls `0x08054236`, which sets NDTP state3 if it was zero.

This is a static explanation for how `sel` and whitelist settings affect NDTP state and selector, but it is not the strongest general explanation for empty MSG. The later-discovered `bin` gate is decisive: with `bin=1` (factory default), the only MSG writer is skipped regardless of `sel`, whitelist, or selected message code. Do not change persistent configuration until the actual `bin`/`sel` values and intended operating mode are confirmed.

The mode-B=7 callback path at `0x0802C876` is registered, but its classifier runs before config restore and sees the zeroed input element at boot; it is not the normal default activation route unless that input is later written and the classifier is called again.


The poller helper `0x0804AD2C` reads peripheral register `[base+0x10]`, ANDs it with the supplied mask, and returns 1 when any masked bit is set. The task poller wrappers invert that result with `CLZ/LSR`, so their returned readiness bit is 1 when the peripheral status mask is clear. For slots 0 and 6 these are masks `0x1000` and `0x0400` at `0x40021010`. Thus the `sel` branch is hardware-gated: it runs when the corresponding status bit is clear and the scheduler's counter threshold is met.


## Exact CLIP/RING configuration addresses

The `ic` command is confirmed in the command table (string `ic` at `0x080606D3`, handler `0x08041A94`). It accepts 0..2 and stores at `0x20013C96` (config base +0x1E); CLIP and RING both require this byte to be nonzero.

The three whitelist slots are stored in the config block as 16-byte records:
- slot 0: `pst=0x20013F78`, `pnum=0x20013F79`;
- slot 1: `pst=0x20013F88`, `pnum=0x20013F89`;
- slot 2: `pst=0x20013F98`, `pnum=0x20013F99`.

A slot is active when `(pst & 0xFE) == 2` and its pnum string is nonempty. CLIP activates state1 only when the normalized caller number matches one of these active slots and `ic != 0`. RING activates state1 generically only when `ic != 0` and there are no active nonempty whitelist slots; any active nonempty slot suppresses generic RING activation, even if the incoming caller does not match it.

For a device-side proof, the minimal snapshot is: `ic` (`0x20013C96`), `sel` (`0x20013E6E`), the six whitelist fields above, NDTP state (`0x20015472`), selector (`0x20014960`), mode B (`0x2001409D`), pending flag (`0x20000168`), and MSG (`0x20015496`).


## Factory defaults and strongest likely root cause

The defaults routine `0x08058E98` writes halfword `1` at config offset `+0x1E`, so factory-default `ic=1` at `0x20013C96`. It does not write `+0x1F6`, so factory-default `sel=0`. The `pst/pnum` slots at offsets `+0x300..+0x32F` remain zero/empty in the BSS-backed default configuration.

Therefore, with factory-default `ic=1` and empty whitelist records, a RING event should activate NDTP state1. A persisted active nonempty `pst/pnum` slot with a nonmatching CLIP can suppress generic activation and leave state0. This is relevant to state diagnostics, but it does not override the `bin` gate: if `bin=1`, MSG remains zero even when RING/CLIP successfully activates state1.


Command-table cross-check: `pnum%d` is registered at string pointer `0x080606E8` with handler `0x0805020E`; `pst%d` at `0x0806070D` with handler `0x0805028A`; `ic` at `0x080606D3` with handler `0x08041A94`; and `sel` at `0x08060840` with handler wrapper `0x08053154` / setter `0x08053124`.

## Selector-source trace update (2026-12-17; Actions №307/308)

Both analysis workflows completed successfully:
- Run №307, commit `b9221c4a1ee689f799691c060fe0234dee5f645c`, artifact `17076809766`.
- Run №308, commit `0a6577c80751d78c12bc6731df064c1503de94b6`, artifact `17078921507`.

The corrected `selector-event-global-xrefs.md` is now written with real line breaks. It confirms the seven writes and six reads of NDTP selector byte `0x20014960` previously enumerated; no new writer to that byte was found.

The new source-byte trace confirms explicit code paths that access `0x20002C51`:
- `0x080326A0` reads the byte, decrements it only when it is at least 2, writes it back, mirrors the result to config offset `+0x40C` (RAM `0x20014084`), persists that field, and sets pending byte `0x20000168` to `0x17`.
- `0x080326E2` increments it only while it is at most 9, mirrors/persists the same config field, and also sets pending byte `0x20000168` to `0x17`.
- The descriptor updater family beginning at `0x08043970` reads and adjusts `0x20002C51` and copies a 16-byte descriptor record from the Flash table based at `0x0805C144` into the RAM descriptor at `0x20002C88`.
- Thunk `0x08053224` reads `0x20002C51`, writes it to NDTP selector `0x20014960`, then tail-branches to descriptor dispatcher `0x08032FD0`.

Interpretation: `0x20002C51` is not proven to be an autonomous modem-event selector. The directly decoded handlers show it is also a user/configuration selection byte with increment/decrement and descriptor-refresh paths. The thunk copies that selected value into the NDTP selector, but its runtime caller and dispatch-table ownership are still not proven. Ten raw Flash occurrences of Thumb pointer `0x08053225` exist in the record family `0x0805C624..0x0805C720`; raw pointer presence alone does not establish which records are live or when they dispatch.

Important limitation: the PC-literal/alias pass in `global-20002c51-trace.md` is a linear heuristic and can carry register provenance across function boundaries. Treat its broad access list as candidates, not as a verified list of all writers. The explicit MOVW/MOVT instruction windows above are stronger evidence. No runtime execution or RAM snapshot is available, so this does not establish the last selector value before the MSG builder reads `[NDTP+0x5DE]`.

Next proof required: identify the owners/callers of `0x080326A0`, `0x080326E2`, the `0x08043970` descriptor callbacks, and the ten `0x08053225` pointer records; then trace the live path into `0x08053224` and the event handler. HEX remains unchanged by these analysis runs.


## NDTP object and callback provenance update (Actions №309, 2026-12-17)

Run №309 completed successfully (run ID `49978066962`, artifact `17082475060`). The targeted CFG report now proves the object argument at the NDTP task call:
- `0x0802DA5E` passes R1=`0x20014EB8` into `0x0804CBB0`;
- `0x0804CBB0` preserves that pointer in R5 and passes it through `0x0804D0CE` to `0x0804D190`;
- CFG path to `0x0804E2F0` preserves R4=`0x20014EB8`; `0x0804E2EE` moves R4 to R0 and calls `0x08043710`.
This replaces the earlier heuristic/false-positive object-base inferences. `0x08034004` reads MSG from object+0x5DE=`0x20015496`, and `0x0803F04C` is the only direct decoded store to that field.

The actual NDTP callback registrar is `0x0804E714`, called from `0x0804CD48`, `0x0804CE02`, and `0x0804CE78`. It receives the object pointer in R1, a callback table in R2, and entry count in R3; table records have 20-byte stride. It installs the selected record's +0x08 callback into NDTP object+0x5C0=`0x20015478`. Tables include `0x0805E1C0` (8 entries), `0x0805E260` (10 entries), and `0x0805E3B4` (4 entries). One installed callback candidate is `0x0804AF72`; its body copies a 20-byte constant string into object+0x5CA and returns 1. This is a display/format callback, not the MSG writer.

The ten `0x08053225` words in `0x0805C624..0x0805C720` are not the NDTP callback tables consumed by `0x0804E714`. The latter's confirmed tables are at `0x0805E1C0/0x0805E260/0x0805E3B4`. Also, `0x08032FD0` expects descriptor fields +0x14 (call target) and +0x18 (pointer list), which do not match the C624-family record layout. The known global object `0x200148B4` separately installs callback `0x0804FD5C`, not `0x08053224`.

Additional event-gate finding: callback `0x0802C8CC` checks bit 7 of config byte `0x20013C8D` (config base+0x15) before setting event flag `0x2001EFD1`. Factory defaults at `0x08058EBC` set this byte to `1`, so bit7 is clear in defaults. The XREF scan found only that default writer; other code reads the byte. This likely gates the special EFD1 event, but it is not yet proven to be a universal prerequisite for the normal MSG write path. The MSG writer still requires the event handler path and selector <=28.

Next: trace both direct entries into `0x0803EBF0` (`0x08035A8E` and `0x0804F4FC`), the event source that makes them run, and the selector/event state reaching `0x0803F018..0x0803F04C`. Keep the EFD1 bit7 gate separate from the normal MSG condition until CFG proves their relationship.

## RTC/NMEA event gate detail (Actions №315, 2026-12-17)

Two independent direct entries into the MSG/state handler `0x0803EBF0` are confirmed:
- Main-loop entry: `0x08058750` calls `0x08035A72`; that function calls validity predicate `0x08039DC4`. Predicate reads config byte `0x2001404E` (config base `0x20013C78` + `0x3D6`): returns 1 when value is 0 or 3, otherwise 0. If predicate returns 0, `0x08035A72` checks pending byte `0x2001E274`; when nonzero it clears the byte and branches to `0x0803EBF0`.
- Second entry: `0x0804F4FC` branches to `0x0803EBF0` only after `0x0804F492` passes `0x08039DC4` (must return 1), `0x08039DE0` (must return 0), updates a mask/state byte at `0x20017920`, and sees low three bits equal 3 before advancing the state byte and entering the handler.

`0x2001E274` pending-byte writers found by constant-base scan:
- `0x08039DBE`: sets byte to 1 only when a stored RTC/time value at `[r5]` differs from the prior value at `[r5+4]` (it also updates `[r5+4]`).
- `0x08039B7A`: clears the byte and halfword at `0x2001E272` when the config mode byte at `0x2001404E` is 0 or 3; it is part of the RTC/clock-state updater beginning `0x08039B5C`.
- `0x08035A88`: main-loop consumer clears the pending byte immediately before entering the MSG handler.

Thus the periodic route to MSG is conditional on both a non-0/non-3 RTC mode and a pending time-change flag. This is now a concrete independent reason why MSG can remain empty even if NDTP state has been activated: no pending RTC event means the main-loop route does not enter `0x0803EBF0`. The second route has its own mask/state conditions and is not proven to be always active.

Still unknown: which runtime callback or interrupt invokes the RTC updater/change detector; exact semantic meaning of config+0x3D6 and mask byte `0x20017920`; whether the second callback route runs on the target device; and which selector value is present when `0x0803F04C` executes. Raw Flash occurrences of Thumb pointer `0x0804F493` at `0x0805ECC0` and `0x0805ECD0` suggest callback-table references but do not by themselves prove runtime dispatch.

Run №315 completed successfully. Run №316 contains the next extended RTC updater/callback xref pass and was still in progress at the time of this update. HEX unchanged.
## TIME-mode split and NMEA callback evidence (run №315 artifact re-audit)

Config byte `TIME mode` is `0x2001404E` (`config+0x3D6`). The mode setter at `0x0805464C` accepts only values with high five bits clear (`TST value,#0xF8`), stores the value, persists offset `0x3D6`, then calls `0x08039DC4` and chooses `0x08039B0E` or `0x08039B5C` according to the mode predicate. Predicate `0x08039DC4` returns true exactly for mode 0 or mode 3.

This establishes two disjoint MSG-event regimes:
- TIME mode 0 or 3: main-loop RTC route `0x08035A72` is gated off by `0x08039DC4`; the alternate NMEA callback route can enter `0x0803EBF0` after both mask bits (1 and 2) are present in `0x20017920`, `0x08039DE0` returns zero, and the remaining state/clock comparisons pass.
- TIME mode 1, 2, or 4..7: main-loop route is enabled by the predicate returning zero, but still requires pending byte `0x2001E274` to be set. `0x08039DBE` is the identified setter when a stored RTC/time value changes; `0x08039B7A` clears the pending flag for modes 0/3.

The two raw occurrences of Thumb pointer `0x0804F493` are in adjacent 16-byte Flash records:
- `0x0805ECC0`: callback `0x0804F492`, sentence key `G*RMC` at `0x08060D7E`, state pointer `0x2001DF58`, companion handler pointer `0x0804F7E3`.
- `0x0805ECD0`: callback `0x0804F492`, sentence key `G*GSA` at `0x08060D78`, state pointer `0x20014EA8`, companion handler pointer `0x0804F779`.

These are strong NMEA callback-table candidates, because the records carry NMEA sentence keys and `0x0804F492` consumes an argument 1 or 2 to OR mask bits 1 or 2 into `0x20017920`. However, the table consumer/registration code has not yet been identified; raw records alone do not prove both callbacks are installed at runtime. Also, do not rename `0x20017920` as a generic GGA/RMC mask: the two keys seen in these records are specifically `G*RMC` and `G*GSA`.

Root-cause implication: for TIME mode 0/3, if either required NMEA callback event is missing, or the mask is cleared by the additional state/clock checks, the alternate route will not enter the MSG handler. For TIME modes outside 0/3, the RTC pending flag route must fire. Thus the active TIME mode and availability of its corresponding event source are now central diagnostics. Still unknown: current device TIME mode, actual NMEA sentence reception/callback installation, and selector value at MSG write time.

## RTC updater call-site provenance (run №316)

The extended decoded call/jump-reference scan found exactly two direct call sites for the RTC/clock updater entry `0x08039B5C`:
- `0x0804C30A`, inside the NDTP/task initialization sequence at `0x0804C2F2..0x0804C322`. The surrounding sequence calls `0x08042C94`, `0x0804BC40`, then the RTC updater, followed by `0x0803F840` and other subsystem initializers. This proves that the updater is directly invoked during this initialization path; it does not by itself prove periodic re-entry.
- `0x08054682`, in the TIME-mode configuration setter `0x0805464C`. The setter stores and persists config+0x3D6, calls predicate `0x08039DC4`, and selects `0x08039B0E` for modes 0/3 or `0x08039B5C` for all other accepted modes.

The scan found no direct immediate call/jump references to the pending-flag writer `0x08039DBE` or clear helper `0x08039B7A`; their execution may be internal control flow or indirect dispatch. The RTC updater is therefore proven to run on the initialization/configuration paths above, but a recurring runtime callback/interrupt source for the change detector remains unproven. Do not infer periodic scheduling from the two direct callers.

Run №316 completed successfully. HEX unchanged.


## NMEA table registration and RTC updater callers (Actions №319–320, 2026-12-17)

### NMEA registration is now statically demonstrated

- Startup/initialization code at `0x0804A7EC` reaches the setup block at `0x0804A83E` when the existing pointer at `0x20014EA0` is null. The block forms R0=`0x2001789C`, R1=`0x0805ECB4`, R2=9 and calls `0x0804F90E`.
- The only direct caller found for `0x0804F90E` is `0x0804A850`. Its complete body is: preserve table pointer/count, zero-fill `0x7C` bytes at object+8 using `0x08020F4E`, then store the table pointer and count as two words at object+0 and object+4. Thus the global object at `0x2001789C` is explicitly initialized with the Flash table pointer `0x0805ECB4` and entry count 9. This is stronger than a raw pointer occurrence: the table address is passed to a concrete initializer and persisted in the runtime object.
- Flash data at `0x0805ECB0..0x0805ECEC` contains the associated NMEA metadata and callback/helper pointers, including callback Thumb pointer `0x0804F493` (code `0x0804F492`) and strings referenced at `0x08060D7E` / `0x08060D78` (G*RMC / G*GSA). Do not infer the record stride or claim every row's runtime execution solely from the raw word dump.
- The callback gate `0x0804F492` accepts R2=1 or 2, requires TIME mode 0 or 3 and the `0x2001E273` update predicate to be clear, updates mask `0x20017920`, and reaches MSG handler `0x0803EBF0` only when low three mask bits equal 3 after its consistency checks. This now has a concrete startup table-registration path, though actual callback firing and device runtime values remain unobserved.

### RTC updater callsites

- Direct caller `0x0804C30A` is in the NDTP/task initialization sequence `0x0804C2F2..0x0804C384`; it calls `0x08039B5C` amid other subsystem initialization calls.
- Direct caller `0x08054682` is the TIME-mode setter after writing/persisting config byte `0x2001404E`. The setter first calls predicate `0x08039DC4`; for modes 0/3 it invokes `0x08039B0E`, otherwise it invokes `0x08039B5C`.
- No separate direct caller of the RTC change detector `0x08039DEC` was found beyond `0x08039CC8` and `0x080525A8`; the periodic source or indirect dispatch that sets `0x2001E274` remains unresolved.

Static proof is now sufficient to say the NMEA callback table is installed into the global object by initialization code. It is not sufficient to say that the callback has fired on the target device, that both candidate sentences are currently arriving, or that a particular TIME mode is selected at runtime. HEX remains unchanged.


## NMEA byte-stream parser identification (run №321 artifact audit, 2026-12-17)

- Function `0x0804F924` is a byte-stream parser operating on an object passed in R0 and an input byte in R1. It reads parser state at object+`0x60`, uses the buffer beginning at object+`8`, and has explicit branches for byte values `0x24` ('$`), `0x2A` ('*'), `0x0D` (CR), and `0x0A` (LF).
- On the CR path it terminates the accumulated buffer, calls checksum helper `0x08020B48`, and compares the result with the stored checksum at object+`0x5C`. The match path updates counters and begins preparing a set of parser outputs; subsequent dispatch logic is still being traced.
- This identifies a concrete NMEA sentence parser adjacent to the table initializer `0x0804F90E`, but does not yet prove that `0x0804F924` is called by the live UART/GNSS receive path, nor identify the exact indirect callback invocation.
- Additional RTC detector callsite `0x080525A8` remains to be attributed to its containing function and caller chain. New focused CI trace is queued as Actions run №322.

No runtime callback firing has been observed; all conclusions remain static firmware analysis. Original HEX unchanged.


## Message-code table and selector semantics (run №329 audit)

- Flash table `0x0805C144` contains exactly 28 records, stride `0x10`. Each record has two text pointers at `+0x08/+0x0C`; these decode to the user-visible Russian message labels. Examples: code 1 = «Вызов пожарной службы», 2 = «Вызов полиции», 3 = «Вызов скорой медицинской помощи», 8 = «Сход: техническая неисправность», 13 = «По трассе замечаний нет», 28 = «Текущее расписание движения».
- The full table confirms selector semantics: values 1..28 are message choices; value 7 is «Вызов диспетчера на голосовую связь». Code 7 has mode-dependent special handling: in the `bin=3` branch it is diverted to a voice-call path before the MSG writer, while the `bin=2` path can still fall through to the writer after setting an additional flag. Selector 0 is diverted before the writer and represents no selected message. Therefore do not treat code 7 as globally excluded; its behavior depends on `bin` mode.
- `0x20002C51` is the current menu/message selection byte. `0x08053224` copies it to `0x20014960` and dispatches a UI refresh descriptor. The family `0x0805C624..0x0805C720` contains ten 7-word records with this callback pointer and selection-step callbacks (`0x0804B93E`, `0x0804B976`, `0x0804B9AE`, `0x0804B9E6`, `0x0804BA1E`) or table-refresh callbacks (`0x08043970` etc.). This is strong evidence that the callback belongs to the message-selection UI family, but the exact runtime owner/dispatch path for the callback remains to be proven.
- The selector table updater at `0x08043970` uses `0x20002C51-1` as an index into `0x0805C144`, reads the two message-text pointers, and stores them into `0x20002C88/+4`. The selection-step callbacks increment within message-code groups 1..7, 8..12, 13..19, 20..23, and 24..28.
- Factory defaults set config byte `config+0x40C` (`0x20014084`) to 10 at `0x08058F00`. The UI path at `0x0804A4F8..0x0804A524` reads this field, clamps it to 1..10, adds one, writes `0x20002C51`, then dispatches descriptor `0x0805BE04`. This proves a persisted UI selection can seed the current selector byte, but it does not yet prove that this UI callback runs before each RTC/NMEA MSG event.
- Consequence: selector 0 represents no selected message and is diverted before the writer. Selector 7 is mode-dependent: it can be written in `bin=2`, but takes a special voice-call path in `bin=3`. The NMEA and RTC event-entry functions do not assign the selector, so a selection must already have been copied into `0x20014960` by another UI/configuration path before the event handler runs. A runtime RAM snapshot is still required to identify the actual value on the device.


## Critical finding: `bin` mode gates the only MSG writer

- Config byte `0x20013E6F` (absolute RAM `0x20013E6F`, config base `0x20013C78 + 0x1F7`) is the `bin` command setting. Its setter is `0x0804186C`; it parses values 0..3, persists the byte, then calls `0x0804F454` to invalidate the three task timers/slots. The command table contains the Thumb pointer `0x0804186D` at `0x0805DCDC` next to the string `bin`.
- Factory defaults at `0x08058EB2` set this byte to **1**.
- In event handler `0x0803EBF0`, the byte is copied to local `[sp,#0x1C]`. The branch reaching the sole MSG-field store at `0x0803F04C` requires this local mode to equal **2**: mode 3 diverts to a special branch (`0x0803EF8A..0x0803F0A0`); modes 0 and 1 branch away to `0x0803F1F2` and do not reach the MSG store. The only decoded direct store into `NDTP+0x5DE` (`0x20015496`) is `strb.w r0,[r8,#0x5DE]` at `0x0803F04C`.
- The task handler `0x08043710` independently confirms the mode split: it calls the packet builder `0x08034004` only when `bin==2`; mode 0/1/2/3 select different task callbacks via TBB, with mode 1 selecting `0x08035814` and mode 2 selecting `0x0803597A` (and the builder call occurs in the mode-2 branch before that dispatch).
- This is a stronger static explanation for an empty MSG than the earlier selector/whitelist hypotheses: with factory-default `bin=1`, the MSG writer is skipped regardless of whether a valid message code is selected. `bin=2` is necessary for this particular MSG-building path, but it is not sufficient by itself; the event/state gates and a valid selector still have to pass.
- Do not change the setting blindly. First read the actual device value of `bin` and establish which task/transport mode the installation is intended to use. The original HEX remains untouched; all findings are static.


## MSG field initialization confirmed

- NDTP object constructor path: `0x0802DA4E..0x0802DA5E` passes R1=`0x20014EB8` into `0x0804CBB0`; that constructor retains the object pointer in R5 and calls `0x0804AF90` at `0x0804CCA0` with R0=R5.
- `0x0804AF90` sets R1=`0x679` and calls `0x08020F0A`. The helper begins with `mov.w r2,#0` and is the firmware's zero-fill routine. Thus the constructor clears `0x679` bytes beginning at `0x20014EB8`; MSG at `0x20014EB8+0x5DE = 0x20015496` is inside this cleared range and starts as zero.
- The independent writer scan in run №329 found only one decoded store to this field: `0x0803F04C`. No computed-address store to `0x20015496` was found in the seeded interprocedural scan. Combined with the `bin==2` gate, this means `bin=1` leaves the initialized MSG byte at zero.


## Связь selector-copy callback с пользовательским меню

- Root menu callback `0x0804A4C8` (Thumb pointer `0x0804A4C9` хранится в descriptor `0x0805C3F4`) передаёт descriptor `0x0805C748` в dispatcher `0x08032FD0`. Его list `0x0805C864` содержит русские пункты, в том числе «Сообщения диспетчеру» (позиция 3, zero-based); `0x0805C748+0x08` указывает на submenu descriptor `0x0805C3E4`.
- В связанной descriptor family `0x0805C614..0x0805C720` parent pointers на `+0x08` ведут к message-menu nodes `0x0805C320`, `0x0805C33C`, `0x0805C358`, `0x0805C374`, `0x0805C390`, `0x0805C3E4`. В этих 10 records на `+0x10` повторяется callback `0x08053225` (entry `0x08053224`), а на `+0x14` находятся increment/decrement callbacks, ограничивающие выбор диапазонами 1..7, 8..12, 13..19, 20..23 и 24..28. List pointers на `+0x18` указывают на соответствующие menu text arrays.
- Это связывает `0x08053224` не с произвольной Flash-таблицей, а с пользовательским меню «Сообщения диспетчеру». Callback копирует выбранный `0x20002C51` в рабочий selector `0x20014960` и обновляет menu descriptor. Точная точка generic UI BLX-вызова пока не установлена, поэтому не утверждать, что callback исполняется автоматически при каждом RTC/NMEA event.
- Практический смысл при `bin=2`: выбранный код сообщения должен быть передан из меню в `0x20014960` до event-handler. RTC/NMEA callback сами selector не устанавливают. Если меню не выбрало сообщение либо selection не перенесён, selector 0 будет отсечён до MSG writer.


## Независимая проблема текстового форматирования MSG

- Разделять два уровня: байт MSG `0x20015496` и его строковое представление в NAVSCR/транспортном буфере. Даже если `bin=2` и writer `0x0803F04C` записал корректный код, builder `0x08034004` передаёт этот код в formatter `0x08033EF8`.
- В оригинальном HEX formatter индексирует таблицу по адресу `0x200000F0`. Декодированный startup RAM image показывает, что там находятся посторонние инициализированные слова/указатели, а не таблица строк сообщений. Правильная таблица из 28 Flash string pointers расположена по `0x0800F100..0x0800F16F`.
- Отдельный скрипт `patch_firmware.py` создаёт `ASN_GD32F450_rev95_2026-11-09_FIXED.hex`, меняя только formatter lookup sequence и добавляя helper в свободную Flash область. `fixed-hex-validation.md` подтверждает все 28 NUL-terminated string pointers, fallback для code0/invalid, checksum/readback и неизменность всех байтов оригинала вне patch site. Это исправление форматирования, а не `bin`-gate.
- Следовательно, есть два независимых слоя: (1) при `bin!=2` внутренний MSG byte остаётся нулевым; (2) при `bin==2` и записанном коде оригинальный formatter всё ещё может получить неверный текст из-за RAM table base. Сначала диагностировать raw byte `0x20015496`, затем строковый NAVSCR output. Исходный HEX не изменён.

## Сводка пакетной межверсионной проверки (CI run №340)

### Что подтверждено по старой прошивке 2025-07-14

- Инициализирующий блок 0x0804F1F6 выполняет movs r6,#1 на 0x0804F208 и затем strb.w r6,[r4,#0x1F7] на 0x0804F216. То есть код этой init-функции явно устанавливает кандидатный bin byte в 1.
- Тот же байт читается в старой прошивке и сравнивается с 2, а отдельные участки проверяют 3. Существование бинарных режимов и требование режима 2 не являются новой логикой ноябрьской сборки.
- Отдельная запись 0x080363AE проходит через другой setter-путь и не должна смешиваться с init-записью 0x0804F216.
- В старом HEX прямые memory operands с displacement +0x5DE не обнаружены. Это не доказывает отсутствия MSG: layout старого NDTP object может отличаться, либо поле может адресоваться через вычисленный pointer. Старый MSG writer пока не установлен.
- Без xref/call graph для 0x0804F1F6 корректно говорить «инициализирующий блок пишет 1», но не утверждать, что он вызывается при каждом factory reset или при любом запуске устройства.

### Совокупная картина для 2026-11-09

1. NDTP constructor zero-fills 0x679 bytes from 0x20014EB8; MSG byte 0x20015496 начинает с нуля.
2. Единственный decoded direct writer этого байта — 0x0803F04C в event handler 0x0803EBF0; его ветка требует bin==2.
3. NDTP task handler 0x08043710 вызывает packet builder 0x08034004 только в bin==2 ветке. Следовательно, при bin=1 внутренний MSG и packet builder остаются неактивны независимо от selector/whitelist/RTC/NMEA.
4. Если bin=2, остаются независимые условия: state/event path, selector 1..28, корректная доставка выбранного кода из меню в 0x20014960.
5. Даже при ненулевом MSG original formatter может выдать неправильный текст: он использует RAM base 0x200000F0 вместо Flash pointer table 0x0800F100. Отдельный _FIXED.hex исправляет именно formatter, но не режимный gate.
6. CIPSEND (0x08062010) и dispatcher 0x0804E800 присутствуют. Однако прямой dataflow от builder output (NDTP+0x1B8 area) к CIPSEND payload buffer пока не доказан; транспортную связь не объявлять установленной.

### Следующий комплексный тест

- Найти все callers/descriptor pointers на старую init-функцию 0x0804F1F6 и подтвердить её роль.
- Проследить builder return pointer и аргументы helper 0x08044E24 через промежуточную очередь/объект до CIPSEND 0x0804E330.
- Сравнить старую и новую NDTP object initialization, MSG writer, builder and formatter по provenance, а не только по одинаковым displacement.
- На устройстве снять значения 0x20013E6F, 0x20015496, 0x20014960, 0x20002C51, 0x20015472 до и после события. До такого snapshot не менять bin вслепую.
## Уточнение полного пакетного прохода (CI run №340)

### Старый MSG layout (2025)

- Предыдущее замечание «в старом HEX нет `+0x5DE`» было верным, но неполным: старый formatter `0x08038B4C` читает byte code по `[r4+0x1E0]`; ещё одно чтение того же displacement — `0x08038D1C`.
- В старом образе есть candidate byte writer `0x08042250: strb.w r0,[r1,#0x1E0]`; `0x0803AD9C: strd r1,r1,[r0,#0x1E0]` — другая запись, возможно другая структура. Пока не установлен runtime base для `r1` в `0x08042250`, не объявлять его доказанным NDTP MSG writer.
- Старый formatter использует Flash table `0x080518A4` с 28 записями; это отличается от сломанного RAM-base lookup в 2026. Значит, регрессия formatter в 2026 подтверждена сравнением реализаций.

### Полная связка builder -> send descriptor -> CIPSEND (2026)

- `0x08043710` получает NDTP object в R0; при `bin==2` выполняет `BL 0x08034004` на `0x080437AE`.
- Builder использует `object+0x1B8` как начало record/output area (`0x0803406A..0x08034076`) и включает MSG byte `[object+0x5DE]` в параметры форматтера (`0x08034032..0x08034038`).
- В owner/state-machine того же NDTP object `0x0804E300` вычисляет `R1=object+0x1BA` и `STRD R1,R2,[object+0x1A4]`: pointer payload и length помещаются в send descriptor; `0x0804E320` повторно читает length из `[object+0x1A8]`.
- Затем `0x0804E324..0x0804E330` формирует `AT+CIPSEND=%u,%u` и вызывает modem command dispatcher `0x0804E800`. Следовательно, статическая связь от NDTP record buffer к payload pointer/length CIPSEND descriptor подтверждена; это не только соседство call graph.
- Ограничение: статический код не доказывает фактическое исполнение ветви, завершение UART передачи, ответ модема или приём сервером. Для этого нужны runtime trace/log.

### Обновлённая оценка

Имеются две независимые причины, способные дать пустой/неверный MSG на сервере: (1) `bin!=2` не даёт записать внутренний MSG и не запускает builder; (2) при ненулевом MSG исходный formatter 2026 обращается к неправильной таблице строк. Первый фактор зависит от сохранённой конфигурации устройства; второй — детерминированный дефект исходного 2026 HEX. Исправленный HEX устраняет только formatter defect, а не режимный gate.

## Уточнение границы транспортного доказательства

Пакетный разбор `0x0804E2F0..0x0804E330` подтвердил подготовку send descriptor и команду `AT+CIPSEND`: `LDRH R2,[R4,#0x1B8]`, `ADD R1,R4,#0x1BA`, `STRD R1,R2,[R4,#0x1A4]`, затем `LDR R2,[R4,#0x1A8]` и вызов `0x0804E800`. При этом поиск всех прямых decoded operands `+0x1A4/+0x1A8/+0x1AC` пока не показал downstream load из `+0x1A4`; возможно, указатель потребляется через callback/обобщённую socket/DMA-ветку. Поэтому формулировка точная: descriptor + CIPSEND setup доказаны, выдача самих payload bytes в UART и приём сервером — нет.

Старая версия требует отдельного base-provenance аудита: её форматтер использует `+0x1E0`, а `0x08042250` — только кандидат writer-а, пока не доказано, что базовый регистр указывает на старый NDTP object. Также caller старого init-блока, записывающего `bin=1`, остаётся открытым.
