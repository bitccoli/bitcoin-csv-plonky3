; Inheritance or recovery vault (plans/02a §6.2).
; The owner can spend at any time; the heir only from the unlock epoch on.
; p0 owner tag = H2(owner secret, 0), p1 unlock epoch, p2 heir tag = H2(heir secret, 0)
; wit0 path (1 owner, 0 heir), wit1 spender secret
LDW r0, 0           ; path
LDW r1, 1           ; spender secret
H2  r1, r1, r7
LDC r2, p0
LDC r3, p2
SEL r2, r2, r3, r0
EQ  r1, r1, r2      ; authenticated
LDC r2, p1
LDC r3, epoch
LE  r2, r2, r3      ; unlocked
OR  r2, r2, r0      ; the owner is never locked
MUL r1, r1, r2
ASSERT r1
