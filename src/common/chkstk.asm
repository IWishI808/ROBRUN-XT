; Minimal __chkstk for the freestanding payload (x64 stack probing).
; MSVC x64 convention: EAX in = total stack allocation size, and the caller
; does `sub rsp, rax` after the call — so RAX must be preserved (returned).
; Probes every page between (rsp - size) and rsp so the guard page expands.
_TEXT SEGMENT
__chkstk PROC
    mov  r10, rsp
    sub  r10, rax          ; r10 = lowest address the frame will touch
    mov  r11, rax          ; keep the size (r11 is volatile)
    mov  rax, rsp
    sub  rax, 4096         ; first page below current rsp
@@next:
    cmp  rax, r10
    jbe  @@last
    test dword ptr [rax], 0
    sub  rax, 4096
    jmp  @@next
@@last:
    test dword ptr [r10], 0
    mov  rax, r11          ; return the original size in RAX
    ret
__chkstk ENDP
_TEXT ENDS
END
