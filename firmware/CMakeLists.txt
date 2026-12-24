cmake_minimum_required(VERSION 3.13)

# Select RP2350 before importing the SDK so UF2 metadata targets RP2350 ARM-S.
set(PICO_BOARD pico2 CACHE STRING "Board type")
set(PICO_PLATFORM rp2350 CACHE STRING "Pico SDK platform")

if (NOT DEFINED ENV{PICO_SDK_PATH})
    message(FATAL_ERROR "Set PICO_SDK_PATH to your Raspberry Pi Pico SDK checkout")
endif()
include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)

project(rp2350_voice_assistant C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

add_executable(voice_assistant
    src/main.c
    src/va_protocol.c
    src/usb_transport.c
    src/touch_cst820.c
    src/co5300.c
)

pico_generate_pio_header(voice_assistant ${CMAKE_CURRENT_LIST_DIR}/src/qspi_tx.pio)

target_include_directories(voice_assistant PRIVATE src)
target_link_libraries(voice_assistant
    pico_stdlib
    hardware_i2c
    hardware_pio
)

# USB stdio provides the CDC byte stream; firmware sends no human-readable logs
# over this endpoint because it carries binary framed packets.
pico_enable_stdio_usb(voice_assistant 1)
pico_enable_stdio_uart(voice_assistant 0)

pico_add_extra_outputs(voice_assistant)
