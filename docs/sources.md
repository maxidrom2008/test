# Hardware source references

- Waveshare RP2350 product/wiki page: https://www.waveshare.com/wiki/RP2350-Touch-AMOLED-1.8
- Waveshare schematic PDF: https://files.waveshare.com/wiki/RP2350-Touch-AMOLED-1.8/RP2350-Touch-AMOLED-1.8.pdf
- Waveshare's indexed product page currently describes the original SH8601/FT3168 configuration; owner-provided V2.0 table identifies CO5300AF-05/CST820.
- Third-party RP2350 board implementation used only as a provisional pinout cross-check: https://github.com/rbirkby/waveshare-touch-amoled-1.8-fluidparticles
- A public minimal import of Waveshare's original RP2350 display/touch demo identifies its source ZIP and SHA-256, but its touch file is FT3168 (V1): https://tangled.org/alice.mosphere.at/tinydraw/blob/blogpost/rp2350/vendor/README.md

Important: do not copy the V1 FT3168/SH8601 code into this V2 project. A V2-specific source package is required for the CST820/CO5300AF-05 implementation.
