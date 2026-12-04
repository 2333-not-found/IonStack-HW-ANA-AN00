.section .rodata
.balign 16

.global embedded_hu_start
.type embedded_hu_start, %object
embedded_hu_start:
.incbin "build/embed/hu_arm64"

.global embedded_hu_end
.type embedded_hu_end, %object
embedded_hu_end:
.byte 0
