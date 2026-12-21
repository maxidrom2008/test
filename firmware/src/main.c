/*
 * RP2350 V2 firmware bring-up skeleton.
 *
 * Not a complete voice assistant firmware yet. Hardware-specific CST820,
 * CO5300AF-05 and ES8311 drivers must be integrated from the matching
 * Waveshare V2 examples after verifying the V2 pin map.
 */
#include <stdio.h>
#include "pico/stdlib.h"

int main(void) {
    stdio_init_all();

    // TODO(V2): initialize CO5300AF-05 AMOLED over QSPI.
    // TODO(V2): initialize CST820 touch controller and detect touch edges.
    // TODO(V2): initialize ES8311, microphone capture and speaker playback.
    // TODO(protocol): implement docs/protocol.md packet framing on USB CDC.
    // TODO(audio): stream mono PCM16 16 kHz with bounded ring buffers.

    while (true) {
        tight_loop_contents();
    }
    return 0;
}
