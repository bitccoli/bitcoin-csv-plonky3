; Persistent royalty NFT (v0.1).
; Every resale must preserve both the contract AND its parameters in out0,
; and pay creator p0 at least p1 of asset p2 in out1.
; p0 creator, p1 min royalty, p2 royalty asset
LDC r0, out0.contract
LDC r1, self.contract
EQ  r0, r0, r1          ; keeps contract
LDC r1, out0.params_hash
LDC r2, self.params_hash
EQ  r1, r1, r2          ; keeps params (creator & fee cannot be stripped)
MUL r0, r0, r1
LDC r1, out0.asset
LDC r2, self.asset
EQ  r1, r1, r2          ; keeps NFT asset (blocks 2-input royalty stripping)
MUL r0, r0, r1
LDC r1, out0.value
LDC r2, self.value
EQ  r1, r1, r2          ; keeps NFT value
MUL r0, r0, r1
LDC r1, out1.owner
LDC r2, p0
EQ  r1, r1, r2          ; pays creator
MUL r0, r0, r1
LDC r1, out1.asset
LDC r2, p2
EQ  r1, r1, r2          ; right royalty asset
MUL r0, r0, r1
LDC r1, p1
LDC r2, out1.value
LE  r1, r1, r2          ; paid >= min royalty
MUL r0, r0, r1
LDC r1, out1.contract
ISZERO r1, r1           ; royalty payout must be a plain coin (blocks contract-override theft)
MUL r0, r0, r1
ASSERT r0
