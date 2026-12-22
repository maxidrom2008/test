# План работ и текущее состояние

## Цель
Waveshare RP2350-Touch-AMOLED-1.8 V2: USB CDC PCM16 mono 16 kHz → Windows faster-whisper → LM Studio → Piper → PCM playback via ES8311. UI: CO5300AF-05 + CST820.

## Подтверждено пользователем
- Плата V2: CO5300AF-05, CST820, QSPI, 368×448.
- Исправленный UF2 загружается; экран показывает зелёный кадр.
- Справа есть вертикальная полоса более тёмного зелёного оттенка. Причина пока не определена; не подбирать смещение наугад.

## Реализовано
- Host pipeline and Python framing codec in host/.
- C incremental frame parser and native tests.
- RP2350 diagnostic firmware: CO5300 init/fill, CST820 polling, USB CDC logs.
- Новый диагностический режим: 8 вертикальных RGB565 полос и жёлтая метка последних 8 колонок справа; касание переключает сплошной цвет (красный/синий/белый/чёрный/зелёный) и выводит координаты. Это помогает локализовать геометрию, не исправляя offset вслепую.

## Не завершено
1. Подтвердить точный V2 GPIO mapping LCD/touch/audio по RP2350 V2 источникам.
2. Уточнить CO5300 column/row offset и QSPI timing; проверить паттерн на физической плате.
3. Подтвердить CST820 ID, down/move/up, ориентацию и debounce на плате.
4. Подключить C parser к USB CDC RX/TX, sequence/CRC validation, buffering и flow control.
5. Подтвердить ES8311 I2C address/config, I2S clocks, PA enable и PIO/DMA routing.
6. Реализовать audio capture/playback ring buffers.
7. Добавить текстовый UI после стабилизации рендеринга.
8. End-to-end Windows integration and soak tests.

## Ограничения
- Не переносить V1 SH8601/FT3168 код на V2.
- ESP32-S3 V2 источники подтверждают controller register reference, но не RP2350 pin assignments.
- Не выдавать compile success за hardware success.
- Не просить промежуточную аппаратную проверку до завершения software этапа.
- Для Git updates: base_tree_sha, parent SHA, expected_sha; never force.
