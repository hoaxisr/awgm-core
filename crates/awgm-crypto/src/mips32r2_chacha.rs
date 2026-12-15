//! MIPS32r2 (little-endian, O32 ABI) ChaCha20-Poly1305 & XChaCha20-Poly1305 assembly backend.
//!
//! Used automatically on 32-bit little-endian MIPS targets (`mipsel-unknown-linux-musl`, e.g.
//! Keenetic MT7621 routers) when `--features aws-lc` is not enabled. Provides:
//! - `awgm_chacha20_xor_mips32r2`: keeps all 16 state words in registers across 10 double-rounds
//!   using hardware `rotr` with zero stack spills inside rounds and stack scrubbing on exit.
//! - `awgm_poly1305_blocks_mips32r2`: constant-time radix-2^32 Poly1305 using hardware 32x32->64
//!   `multu`/`maddu` into `HI:LO` (16 MACs per 16-byte block vs 25 in radix-2^26 software Rust).
//!
//! On host targets under `#[cfg(test)]`, bit-exact reference implementations of the same two
//! low-level primitives allow running the full RFC 8439 / XChaCha20 / TLS 1.3 test suite natively.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const XNONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;

#[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
core::arch::global_asm!(
    r#"
    .pushsection .text, "ax", @progbits
    .set    push
    .set    mips32r2
    .set    reorder

.macro  AWGM_QR4 a0,a1,a2,a3, b0,b1,b2,b3, c0,c1,c2,c3, d0,d1,d2,d3
    addu    \a0, \a0, \b0
    addu    \a1, \a1, \b1
    addu    \a2, \a2, \b2
    addu    \a3, \a3, \b3
    xor     \d0, \d0, \a0
    xor     \d1, \d1, \a1
    xor     \d2, \d2, \a2
    xor     \d3, \d3, \a3
    rotr    \d0, \d0, 16
    rotr    \d1, \d1, 16
    rotr    \d2, \d2, 16
    rotr    \d3, \d3, 16
    addu    \c0, \c0, \d0
    addu    \c1, \c1, \d1
    addu    \c2, \c2, \d2
    addu    \c3, \c3, \d3
    xor     \b0, \b0, \c0
    xor     \b1, \b1, \c1
    xor     \b2, \b2, \c2
    xor     \b3, \b3, \c3
    rotr    \b0, \b0, 20
    rotr    \b1, \b1, 20
    rotr    \b2, \b2, 20
    rotr    \b3, \b3, 20
    addu    \a0, \a0, \b0
    addu    \a1, \a1, \b1
    addu    \a2, \a2, \b2
    addu    \a3, \a3, \b3
    xor     \d0, \d0, \a0
    xor     \d1, \d1, \a1
    xor     \d2, \d2, \a2
    xor     \d3, \d3, \a3
    rotr    \d0, \d0, 24
    rotr    \d1, \d1, 24
    rotr    \d2, \d2, 24
    rotr    \d3, \d3, 24
    addu    \c0, \c0, \d0
    addu    \c1, \c1, \d1
    addu    \c2, \c2, \d2
    addu    \c3, \c3, \d3
    xor     \b0, \b0, \c0
    xor     \b1, \b1, \c1
    xor     \b2, \b2, \c2
    xor     \b3, \b3, \c3
    rotr    \b0, \b0, 25
    rotr    \b1, \b1, 25
    rotr    \b2, \b2, 25
    rotr    \b3, \b3, 25
.endm

.macro  AWGM_POLY_STEP
    addu    $s0, $s0, $t7
    sltu    $v1, $s0, $t7

    addu    $t8, $t8, $v1
    sltu    $t7, $t8, $v1
    addu    $s1, $s1, $t8
    sltu    $v1, $s1, $t8
    addu    $v1, $v1, $t7

    addu    $t9, $t9, $v1
    sltu    $t7, $t9, $v1
    addu    $s2, $s2, $t9
    sltu    $v1, $s2, $t9
    addu    $v1, $v1, $t7

    addu    $v0, $v0, $v1
    sltu    $t7, $v0, $v1
    addu    $s3, $s3, $v0
    sltu    $v1, $s3, $v0
    addu    $v1, $v1, $t7

    addu    $s4, $s4, $a3
    addu    $s4, $s4, $v1

    multu   $s0, $t0
    maddu   $s1, $t6
    maddu   $s2, $t5
    maddu   $s3, $t4
    mflo    $s5
    mfhi    $v0

    mtlo    $v0
    mthi    $zero
    maddu   $s0, $t1
    maddu   $s1, $t0
    maddu   $s2, $t6
    maddu   $s3, $t5
    maddu   $s4, $t4
    mflo    $s6
    mfhi    $v0

    mtlo    $v0
    mthi    $zero
    maddu   $s0, $t2
    maddu   $s1, $t1
    maddu   $s2, $t0
    maddu   $s3, $t6
    maddu   $s4, $t5
    mflo    $s7
    mfhi    $v0

    mtlo    $v0
    mthi    $zero
    maddu   $s0, $t3
    maddu   $s1, $t2
    maddu   $s2, $t1
    maddu   $s3, $t0
    maddu   $s4, $t6
    mflo    $fp
    mfhi    $v0

    mul     $t7, $s4, $t0
    addu    $t7, $t7, $v0

    andi    $s4, $t7, 3
    srl     $t8, $t7, 2
    sll     $t9, $t8, 2
    addu    $t8, $t8, $t9

    addu    $s0, $s5, $t8
    sltu    $v1, $s0, $t8
    addu    $s1, $s6, $v1
    sltu    $v1, $s1, $v1
    addu    $s2, $s7, $v1
    sltu    $v1, $s2, $v1
    addu    $s3, $fp, $v1
    sltu    $v1, $s3, $v1
    addu    $s4, $s4, $v1
.endm

.macro  AWGM_XOR_ALIGNED xreg, soff, boff
    lw      $v0, \soff($sp)
    lw      $v1, \boff($a1)
    addu    \xreg, \xreg, $v0
    xor     \xreg, \xreg, $v1
    sw      \xreg, \boff($a0)
.endm

.macro  AWGM_XOR_UNALIGNED xreg, soff, boff
    lw      $v0, \soff($sp)
    lwl     $v1, (\boff+3)($a1)
    lwr     $v1, \boff($a1)
    addu    \xreg, \xreg, $v0
    xor     \xreg, \xreg, $v1
    swl     \xreg, (\boff+3)($a0)
    swr     \xreg, \boff($a0)
.endm

.macro  AWGM_STORE_KS xreg, soff, boff
    lw      $v0, \soff($sp)
    addu    \xreg, \xreg, $v0
    sw      \xreg, \boff($sp)
.endm

    .p2align 2
    .globl  awgm_chacha20_xor_mips32r2
    .type   awgm_chacha20_xor_mips32r2, @function
awgm_chacha20_xor_mips32r2:
    beqz    $a2, .Lawgm_cc_early_ret

    addiu   $sp, $sp, -176
    sw      $s0, 128($sp)
    sw      $s1, 132($sp)
    sw      $s2, 136($sp)
    sw      $s3, 140($sp)
    sw      $s4, 144($sp)
    sw      $s5, 148($sp)
    sw      $s6, 152($sp)
    sw      $s7, 156($sp)
    sw      $fp, 160($sp)
    sw      $ra, 164($sp)

    li      $v0, 0x61707865
    sw      $v0, 64($sp)
    li      $v0, 0x3320646e
    sw      $v0, 68($sp)
    li      $v0, 0x79622d32
    sw      $v0, 72($sp)
    li      $v0, 0x6b206574
    sw      $v0, 76($sp)

    lw      $v0, 0($a3)
    lw      $v1, 4($a3)
    sw      $v0, 80($sp)
    sw      $v1, 84($sp)
    lw      $v0, 8($a3)
    lw      $v1, 12($a3)
    sw      $v0, 88($sp)
    sw      $v1, 92($sp)
    lw      $v0, 16($a3)
    lw      $v1, 20($a3)
    sw      $v0, 96($sp)
    sw      $v1, 100($sp)
    lw      $v0, 24($a3)
    lw      $v1, 28($a3)
    sw      $v0, 104($sp)
    sw      $v1, 108($sp)

    lw      $s7, 192($sp)
    lw      $fp, 196($sp)
    sw      $s7, 112($sp)
    lw      $v0, 0($fp)
    lw      $v1, 4($fp)
    sw      $v0, 116($sp)
    sw      $v1, 120($sp)
    lw      $v0, 8($fp)
    sw      $v0, 124($sp)

    or      $fp, $a0, $a1
    andi    $fp, $fp, 3

.Lawgm_cc_block_loop:
    lw      $t0, 64($sp)
    lw      $t1, 68($sp)
    lw      $t2, 72($sp)
    lw      $t3, 76($sp)
    lw      $t4, 80($sp)
    lw      $t5, 84($sp)
    lw      $t6, 88($sp)
    lw      $t7, 92($sp)
    lw      $t8, 96($sp)
    lw      $t9, 100($sp)
    lw      $s0, 104($sp)
    lw      $s1, 108($sp)
    move    $s2, $s7
    lw      $s3, 116($sp)
    lw      $s4, 120($sp)
    lw      $s5, 124($sp)

    sw      $s7, 112($sp)
    li      $s6, 10

.Lawgm_cc_round_loop:
    AWGM_QR4 $t0,$t1,$t2,$t3, $t4,$t5,$t6,$t7, $t8,$t9,$s0,$s1, $s2,$s3,$s4,$s5
    AWGM_QR4 $t0,$t1,$t2,$t3, $t5,$t6,$t7,$t4, $s0,$s1,$t8,$t9, $s5,$s2,$s3,$s4

    addiu   $s6, $s6, -1
    bnez    $s6, .Lawgm_cc_round_loop

    addiu   $s7, $s7, 1

    sltiu   $v0, $a2, 64
    bnez    $v0, .Lawgm_cc_tail

    bnez    $fp, .Lawgm_cc_unaligned

    AWGM_XOR_ALIGNED $t0, 64,  0
    AWGM_XOR_ALIGNED $t1, 68,  4
    AWGM_XOR_ALIGNED $t2, 72,  8
    AWGM_XOR_ALIGNED $t3, 76,  12
    AWGM_XOR_ALIGNED $t4, 80,  16
    AWGM_XOR_ALIGNED $t5, 84,  20
    AWGM_XOR_ALIGNED $t6, 88,  24
    AWGM_XOR_ALIGNED $t7, 92,  28
    AWGM_XOR_ALIGNED $t8, 96,  32
    AWGM_XOR_ALIGNED $t9, 100, 36
    AWGM_XOR_ALIGNED $s0, 104, 40
    AWGM_XOR_ALIGNED $s1, 108, 44
    AWGM_XOR_ALIGNED $s2, 112, 48
    AWGM_XOR_ALIGNED $s3, 116, 52
    AWGM_XOR_ALIGNED $s4, 120, 56
    AWGM_XOR_ALIGNED $s5, 124, 60

    addiu   $a0, $a0, 64
    addiu   $a1, $a1, 64
    addiu   $a2, $a2, -64
    bnez    $a2, .Lawgm_cc_block_loop
    b       .Lawgm_cc_done

.Lawgm_cc_unaligned:
    AWGM_XOR_UNALIGNED $t0, 64,  0
    AWGM_XOR_UNALIGNED $t1, 68,  4
    AWGM_XOR_UNALIGNED $t2, 72,  8
    AWGM_XOR_UNALIGNED $t3, 76,  12
    AWGM_XOR_UNALIGNED $t4, 80,  16
    AWGM_XOR_UNALIGNED $t5, 84,  20
    AWGM_XOR_UNALIGNED $t6, 88,  24
    AWGM_XOR_UNALIGNED $t7, 92,  28
    AWGM_XOR_UNALIGNED $t8, 96,  32
    AWGM_XOR_UNALIGNED $t9, 100, 36
    AWGM_XOR_UNALIGNED $s0, 104, 40
    AWGM_XOR_UNALIGNED $s1, 108, 44
    AWGM_XOR_UNALIGNED $s2, 112, 48
    AWGM_XOR_UNALIGNED $s3, 116, 52
    AWGM_XOR_UNALIGNED $s4, 120, 56
    AWGM_XOR_UNALIGNED $s5, 124, 60

    addiu   $a0, $a0, 64
    addiu   $a1, $a1, 64
    addiu   $a2, $a2, -64
    bnez    $a2, .Lawgm_cc_block_loop
    b       .Lawgm_cc_done

.Lawgm_cc_tail:
    AWGM_STORE_KS $t0, 64,  0
    AWGM_STORE_KS $t1, 68,  4
    AWGM_STORE_KS $t2, 72,  8
    AWGM_STORE_KS $t3, 76,  12
    AWGM_STORE_KS $t4, 80,  16
    AWGM_STORE_KS $t5, 84,  20
    AWGM_STORE_KS $t6, 88,  24
    AWGM_STORE_KS $t7, 92,  28
    AWGM_STORE_KS $t8, 96,  32
    AWGM_STORE_KS $t9, 100, 36
    AWGM_STORE_KS $s0, 104, 40
    AWGM_STORE_KS $s1, 108, 44
    AWGM_STORE_KS $s2, 112, 48
    AWGM_STORE_KS $s3, 116, 52
    AWGM_STORE_KS $s4, 120, 56
    AWGM_STORE_KS $s5, 124, 60

    move    $t0, $sp
.Lawgm_cc_tail_loop:
    lbu     $v0, 0($t0)
    lbu     $v1, 0($a1)
    xor     $v0, $v0, $v1
    sb      $v0, 0($a0)
    addiu   $t0, $t0, 1
    addiu   $a1, $a1, 1
    addiu   $a0, $a0, 1
    addiu   $a2, $a2, -1
    bnez    $a2, .Lawgm_cc_tail_loop

.Lawgm_cc_done:
    sw      $zero, 0($sp)
    sw      $zero, 4($sp)
    sw      $zero, 8($sp)
    sw      $zero, 12($sp)
    sw      $zero, 16($sp)
    sw      $zero, 20($sp)
    sw      $zero, 24($sp)
    sw      $zero, 28($sp)
    sw      $zero, 32($sp)
    sw      $zero, 36($sp)
    sw      $zero, 40($sp)
    sw      $zero, 44($sp)
    sw      $zero, 48($sp)
    sw      $zero, 52($sp)
    sw      $zero, 56($sp)
    sw      $zero, 60($sp)
    sw      $zero, 80($sp)
    sw      $zero, 84($sp)
    sw      $zero, 88($sp)
    sw      $zero, 92($sp)
    sw      $zero, 96($sp)
    sw      $zero, 100($sp)
    sw      $zero, 104($sp)
    sw      $zero, 108($sp)
    sw      $zero, 112($sp)
    sw      $zero, 116($sp)
    sw      $zero, 120($sp)
    sw      $zero, 124($sp)

    lw      $s0, 128($sp)
    lw      $s1, 132($sp)
    lw      $s2, 136($sp)
    lw      $s3, 140($sp)
    lw      $s4, 144($sp)
    lw      $s5, 148($sp)
    lw      $s6, 152($sp)
    lw      $s7, 156($sp)
    lw      $fp, 160($sp)
    lw      $ra, 164($sp)
    addiu   $sp, $sp, 176
.Lawgm_cc_early_ret:
    jr      $ra
    .size   awgm_chacha20_xor_mips32r2, .-awgm_chacha20_xor_mips32r2

    /* Fast counter=0 single-block generator writing 4 words (16B AWG HPK) or
     * 8 words (32B Poly1305 OTK) directly to out_u32 with zero secret stack state.
     * Args: $a0=out_u32, $a1=key_u32, $a2=nonce_u32, $a3=out_words (4 or 8). */
    .p2align 2
    .globl  awgm_chacha20_block0_mips32r2
    .type   awgm_chacha20_block0_mips32r2, @function
awgm_chacha20_block0_mips32r2:
    addiu   $sp, $sp, -32
    sw      $s0, 0($sp)
    sw      $s1, 4($sp)
    sw      $s2, 8($sp)
    sw      $s3, 12($sp)
    sw      $s4, 16($sp)
    sw      $s5, 20($sp)
    sw      $s6, 24($sp)

    li      $t0, 0x61707865
    li      $t1, 0x3320646e
    li      $t2, 0x79622d32
    li      $t3, 0x6b206574
    lw      $t4, 0($a1)
    lw      $t5, 4($a1)
    lw      $t6, 8($a1)
    lw      $t7, 12($a1)
    lw      $t8, 16($a1)
    lw      $t9, 20($a1)
    lw      $s0, 24($a1)
    lw      $s1, 28($a1)
    move    $s2, $zero
    lw      $s3, 0($a2)
    lw      $s4, 4($a2)
    lw      $s5, 8($a2)
    li      $s6, 10

.Lawgm_b0_round_loop:
    AWGM_QR4 $t0,$t1,$t2,$t3, $t4,$t5,$t6,$t7, $t8,$t9,$s0,$s1, $s2,$s3,$s4,$s5
    AWGM_QR4 $t0,$t1,$t2,$t3, $t5,$t6,$t7,$t4, $s0,$s1,$t8,$t9, $s5,$s2,$s3,$s4

    addiu   $s6, $s6, -1
    bnez    $s6, .Lawgm_b0_round_loop

    li      $v0, 0x61707865
    addu    $t0, $t0, $v0
    li      $v1, 0x3320646e
    addu    $t1, $t1, $v1
    li      $v0, 0x79622d32
    addu    $t2, $t2, $v0
    li      $v1, 0x6b206574
    addu    $t3, $t3, $v1
    sw      $t0, 0($a0)
    sw      $t1, 4($a0)
    sw      $t2, 8($a0)
    sw      $t3, 12($a0)

    sltiu   $v0, $a3, 5
    bnez    $v0, .Lawgm_b0_done

    lw      $v0, 0($a1)
    lw      $v1, 4($a1)
    addu    $t4, $t4, $v0
    addu    $t5, $t5, $v1
    lw      $v0, 8($a1)
    lw      $v1, 12($a1)
    addu    $t6, $t6, $v0
    addu    $t7, $t7, $v1
    sw      $t4, 16($a0)
    sw      $t5, 20($a0)
    sw      $t6, 24($a0)
    sw      $t7, 28($a0)

.Lawgm_b0_done:
    lw      $s0, 0($sp)
    lw      $s1, 4($sp)
    lw      $s2, 8($sp)
    lw      $s3, 12($sp)
    lw      $s4, 16($sp)
    lw      $s5, 20($sp)
    lw      $s6, 24($sp)
    addiu   $sp, $sp, 32
    jr      $ra
    .size   awgm_chacha20_block0_mips32r2, .-awgm_chacha20_block0_mips32r2

    .p2align 2
    .globl  awgm_poly1305_blocks_mips32r2
    .type   awgm_poly1305_blocks_mips32r2, @function
awgm_poly1305_blocks_mips32r2:
    srl     $v0, $a2, 4
    beqz    $v0, .Lawgm_poly_early_ret
    sll     $v0, $v0, 4

    addiu   $sp, $sp, -40
    sw      $s0, 0($sp)
    sw      $s1, 4($sp)
    sw      $s2, 8($sp)
    sw      $s3, 12($sp)
    sw      $s4, 16($sp)
    sw      $s5, 20($sp)
    sw      $s6, 24($sp)
    sw      $s7, 28($sp)
    sw      $fp, 32($sp)
    sw      $ra, 36($sp)

    addu    $a2, $a1, $v0

    lw      $s0, 0($a0)
    lw      $s1, 4($a0)
    lw      $s2, 8($a0)
    lw      $s3, 12($a0)
    lw      $s4, 16($a0)

    lw      $t0, 20($a0)
    lw      $t1, 24($a0)
    lw      $t2, 28($a0)
    lw      $t3, 32($a0)
    lw      $t4, 36($a0)
    lw      $t5, 40($a0)
    lw      $t6, 44($a0)

    andi    $ra, $a1, 3
    bnez    $ra, .Lawgm_poly_unaligned_loop

.Lawgm_poly_aligned_loop:
    lw      $t7, 0($a1)
    lw      $t8, 4($a1)
    lw      $t9, 8($a1)
    lw      $v0, 12($a1)
    AWGM_POLY_STEP
    addiu   $a1, $a1, 16
    bne     $a1, $a2, .Lawgm_poly_aligned_loop
    b       .Lawgm_poly_finish

.Lawgm_poly_unaligned_loop:
    lwl     $t7, 3($a1)
    lwr     $t7, 0($a1)
    lwl     $t8, 7($a1)
    lwr     $t8, 4($a1)
    lwl     $t9, 11($a1)
    lwr     $t9, 8($a1)
    lwl     $v0, 15($a1)
    lwr     $v0, 12($a1)
    AWGM_POLY_STEP
    addiu   $a1, $a1, 16
    bne     $a1, $a2, .Lawgm_poly_unaligned_loop

.Lawgm_poly_finish:
    sw      $s0, 0($a0)
    sw      $s1, 4($a0)
    sw      $s2, 8($a0)
    sw      $s3, 12($a0)
    sw      $s4, 16($a0)

    lw      $s0, 0($sp)
    lw      $s1, 4($sp)
    lw      $s2, 8($sp)
    lw      $s3, 12($sp)
    lw      $s4, 16($sp)
    lw      $s5, 20($sp)
    lw      $s6, 24($sp)
    lw      $s7, 28($sp)
    lw      $fp, 32($sp)
    lw      $ra, 36($sp)
    addiu   $sp, $sp, 40
.Lawgm_poly_early_ret:
    jr      $ra
    .size   awgm_poly1305_blocks_mips32r2, .-awgm_poly1305_blocks_mips32r2

    .purgem AWGM_QR4
    .purgem AWGM_POLY_STEP
    .purgem AWGM_XOR_ALIGNED
    .purgem AWGM_XOR_UNALIGNED
    .purgem AWGM_STORE_KS
    .set    pop
    .popsection
"#
);

#[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
unsafe extern "C" {
    fn awgm_chacha20_xor_mips32r2(
        out: *mut u8,
        inp: *const u8,
        len: usize,
        key: *const u32,
        counter: u32,
        nonce: *const u32,
    );
    fn awgm_chacha20_block0_mips32r2(
        out: *mut u32,
        key: *const u32,
        nonce: *const u32,
        out_words: usize,
    );
    fn awgm_poly1305_blocks_mips32r2(
        st: *mut u32,
        m: *const u8,
        len: usize,
        hibit: u32,
    );
}

#[inline(always)]
fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

#[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
fn chacha20_xor_in_place(buf: &mut [u8], key: &[u32; 8], mut counter: u32, nonce: &[u32; 3]) {
    let mut init = Zeroizing::new([0u32; 16]);
    init[0] = 0x6170_7865;
    init[1] = 0x3320_646e;
    init[2] = 0x7962_2d32;
    init[3] = 0x6b20_6574;
    init[4..12].copy_from_slice(key);
    init[13..16].copy_from_slice(nonce);

    for chunk in buf.chunks_mut(64) {
        init[12] = counter;
        counter = counter.wrapping_add(1);
        let mut w = Zeroizing::new(*init);
        for _ in 0..10 {
            qr(&mut w, 0, 4, 8, 12);
            qr(&mut w, 1, 5, 9, 13);
            qr(&mut w, 2, 6, 10, 14);
            qr(&mut w, 3, 7, 11, 15);
            qr(&mut w, 0, 5, 10, 15);
            qr(&mut w, 1, 6, 11, 12);
            qr(&mut w, 2, 7, 8, 13);
            qr(&mut w, 3, 4, 9, 14);
        }
        let mut ks = Zeroizing::new([0u8; 64]);
        for i in 0..16 {
            let word = w[i].wrapping_add(init[i]).to_le_bytes();
            ks[i * 4..i * 4 + 4].copy_from_slice(&word);
        }
        for (b, k) in chunk.iter_mut().zip(ks.iter()) {
            *b ^= *k;
        }
    }
}

#[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
#[inline]
fn chacha20_xor_in_place(buf: &mut [u8], key: &[u32; 8], counter: u32, nonce: &[u32; 3]) {
    if buf.is_empty() {
        return;
    }
    let ptr = buf.as_mut_ptr();
    unsafe {
        awgm_chacha20_xor_mips32r2(ptr, ptr as *const u8, buf.len(), key.as_ptr(), counter, nonce.as_ptr());
    }
}

#[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
fn poly1305_blocks(st: &mut [u32; 12], data: &[u8], hibit: u32) {
    let mut h0 = st[0];
    let mut h1 = st[1];
    let mut h2 = st[2];
    let mut h3 = st[3];
    let mut h4 = st[4];
    let (r0, r1, r2, r3) = (st[5], st[6], st[7], st[8]);
    let (s1, s2, s3) = (st[9], st[10], st[11]);

    for blk in data.chunks_exact(16) {
        let m0 = u32::from_le_bytes([blk[0], blk[1], blk[2], blk[3]]);
        let m1 = u32::from_le_bytes([blk[4], blk[5], blk[6], blk[7]]);
        let m2 = u32::from_le_bytes([blk[8], blk[9], blk[10], blk[11]]);
        let m3 = u32::from_le_bytes([blk[12], blk[13], blk[14], blk[15]]);

        let (t0, c0) = h0.overflowing_add(m0);
        h0 = t0;
        let (t1, c1a) = h1.overflowing_add(m1);
        let (t1, c1b) = t1.overflowing_add(c0 as u32);
        h1 = t1;
        let (t2, c2a) = h2.overflowing_add(m2);
        let (t2, c2b) = t2.overflowing_add((c1a as u32) + (c1b as u32));
        h2 = t2;
        let (t3, c3a) = h3.overflowing_add(m3);
        let (t3, c3b) = t3.overflowing_add((c2a as u32) + (c2b as u32));
        h3 = t3;
        h4 = h4.wrapping_add(hibit).wrapping_add((c3a as u32) + (c3b as u32));

        let d0 = (h0 as u64) * (r0 as u64)
            + (h1 as u64) * (s3 as u64)
            + (h2 as u64) * (s2 as u64)
            + (h3 as u64) * (s1 as u64);
        let d1 = (d0 >> 32)
            + (h0 as u64) * (r1 as u64)
            + (h1 as u64) * (r0 as u64)
            + (h2 as u64) * (s3 as u64)
            + (h3 as u64) * (s2 as u64)
            + (h4 as u64) * (s1 as u64);
        let d2 = (d1 >> 32)
            + (h0 as u64) * (r2 as u64)
            + (h1 as u64) * (r1 as u64)
            + (h2 as u64) * (r0 as u64)
            + (h3 as u64) * (s3 as u64)
            + (h4 as u64) * (s2 as u64);
        let d3 = (d2 >> 32)
            + (h0 as u64) * (r3 as u64)
            + (h1 as u64) * (r2 as u64)
            + (h2 as u64) * (r1 as u64)
            + (h3 as u64) * (r0 as u64)
            + (h4 as u64) * (s3 as u64);
        let d4 = h4.wrapping_mul(r0).wrapping_add((d3 >> 32) as u32);

        h4 = d4 & 3;
        let c = d4 >> 2;
        let c5 = c.wrapping_add(c << 2);

        let (t0, c0) = (d0 as u32).overflowing_add(c5);
        h0 = t0;
        let (t1, c1) = (d1 as u32).overflowing_add(c0 as u32);
        h1 = t1;
        let (t2, c2) = (d2 as u32).overflowing_add(c1 as u32);
        h2 = t2;
        let (t3, c3) = (d3 as u32).overflowing_add(c2 as u32);
        h3 = t3;
        h4 = h4.wrapping_add(c3 as u32);
    }

    st[0] = h0;
    st[1] = h1;
    st[2] = h2;
    st[3] = h3;
    st[4] = h4;
}

#[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
#[inline]
fn poly1305_blocks(st: &mut [u32; 12], data: &[u8], hibit: u32) {
    let full = data.len() & !15;
    if full == 0 {
        return;
    }
    unsafe {
        awgm_poly1305_blocks_mips32r2(st.as_mut_ptr(), data.as_ptr(), full, hibit);
    }
}

#[inline]
fn load_le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Generates the first 16 bytes of ChaCha20 block 0 (counter = 0) from a pre-expanded
/// `[u32; 8]` key, avoiding per-packet key unpacking and stack scrubbing for AWG 3.x HPK.
#[inline]
pub fn chacha20_block0_16_words(key: &[u32; 8], nonce: &[u8; NONCE_LEN]) -> [u8; 16] {
    let nw = [
        load_le32(&nonce[0..4]),
        load_le32(&nonce[4..8]),
        load_le32(&nonce[8..12]),
    ];
    #[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
    {
        let mut out = [0u32; 4];
        unsafe {
            awgm_chacha20_block0_mips32r2(out.as_mut_ptr(), key.as_ptr(), nw.as_ptr(), 4);
        }
        let mut bytes = [0u8; 16];
        for (i, w) in out.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes
    }
    #[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
    {
        let mut out = [0u8; 16];
        chacha20_xor_in_place(&mut out, key, 0, &nw);
        out
    }
}

#[inline]
fn chacha20_poly_key_words(key: &[u32; 8], nw: &[u32; 3]) -> Zeroizing<[u8; 32]> {
    #[cfg(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc")))]
    {
        let mut words = Zeroizing::new([0u32; 8]);
        unsafe {
            awgm_chacha20_block0_mips32r2(words.as_mut_ptr(), key.as_ptr(), nw.as_ptr(), 8);
        }
        let mut bytes = Zeroizing::new([0u8; 32]);
        for (i, w) in words.iter().enumerate() {
            bytes[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
        }
        bytes
    }
    #[cfg(not(all(target_arch = "mips", target_endian = "little", not(feature = "aws-lc"))))]
    {
        let mut poly_key = Zeroizing::new([0u8; 32]);
        chacha20_xor_in_place(&mut *poly_key, key, 0, nw);
        poly_key
    }
}

/// Applies raw RFC 8439 ChaCha20 keystream XOR in place (used e.g. for AWG 3.0 header protection).
#[inline]
pub fn chacha20_xor_bytes(buf: &mut [u8], key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) {
    let mut kw = Zeroizing::new([0u32; 8]);
    for (i, w) in kw.iter_mut().enumerate() {
        *w = load_le32(&key[i * 4..i * 4 + 4]);
    }
    let nw = [
        load_le32(&nonce[0..4]),
        load_le32(&nonce[4..8]),
        load_le32(&nonce[8..12]),
    ];
    chacha20_xor_in_place(buf, &kw, counter, &nw);
}

#[inline]
fn poly1305_finalize_limbs(
    mut h0: u32,
    mut h1: u32,
    mut h2: u32,
    mut h3: u32,
    h4: u32,
    pad: &[u32; 4],
) -> [u8; TAG_LEN] {
    // Constant-time full reduction mod (2^130 - 5)
    let g0 = (h0 as u64) + 5;
    let g1 = (h1 as u64) + (g0 >> 32);
    let g2 = (h2 as u64) + (g1 >> 32);
    let g3 = (h3 as u64) + (g2 >> 32);
    let g4 = h4.wrapping_add((g3 >> 32) as u32);
    let mask = 0u32.wrapping_sub((g4 >> 2) & 1);
    h0 = (h0 & !mask) | ((g0 as u32) & mask);
    h1 = (h1 & !mask) | ((g1 as u32) & mask);
    h2 = (h2 & !mask) | ((g2 as u32) & mask);
    h3 = (h3 & !mask) | ((g3 as u32) & mask);

    // Add one-time pad mod 2^128
    let mut tag = [0u8; TAG_LEN];
    let t0 = (h0 as u64) + (pad[0] as u64);
    tag[0..4].copy_from_slice(&(t0 as u32).to_le_bytes());
    let t1 = (h1 as u64) + (pad[1] as u64) + (t0 >> 32);
    tag[4..8].copy_from_slice(&(t1 as u32).to_le_bytes());
    let t2 = (h2 as u64) + (pad[2] as u64) + (t1 >> 32);
    tag[8..12].copy_from_slice(&(t2 as u32).to_le_bytes());
    let t3 = (h3 as u64) + (pad[3] as u64) + (t2 >> 32);
    tag[12..16].copy_from_slice(&(t3 as u32).to_le_bytes());
    tag
}

fn poly1305_aead_tag(poly_key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    let mut st = Zeroizing::new([0u32; 12]);
    let r0 = load_le32(&poly_key[0..4]) & 0x0fff_ffff;
    let r1 = load_le32(&poly_key[4..8]) & 0x0fff_fffc;
    let r2 = load_le32(&poly_key[8..12]) & 0x0fff_fffc;
    let r3 = load_le32(&poly_key[12..16]) & 0x0fff_fffc;
    st[5] = r0;
    st[6] = r1;
    st[7] = r2;
    st[8] = r3;
    st[9] = r1 + (r1 >> 2);
    st[10] = r2 + (r2 >> 2);
    st[11] = r3 + (r3 >> 2);

    let pad = Zeroizing::new([
        load_le32(&poly_key[16..20]),
        load_le32(&poly_key[20..24]),
        load_le32(&poly_key[24..28]),
        load_le32(&poly_key[28..32]),
    ]);

    // AAD (zero-padded to 16-byte boundary per RFC 8439 §2.8)
    let aad_full = aad.len() & !15;
    if aad_full > 0 {
        poly1305_blocks(&mut st, &aad[..aad_full], 1);
    }
    if aad.len() != aad_full {
        let mut blk = [0u8; 16];
        blk[..aad.len() - aad_full].copy_from_slice(&aad[aad_full..]);
        poly1305_blocks(&mut st, &blk, 1);
    }

    // Ciphertext (zero-padded to 16-byte boundary per RFC 8439 §2.8)
    let ct_full = ciphertext.len() & !15;
    if ct_full > 0 {
        poly1305_blocks(&mut st, &ciphertext[..ct_full], 1);
    }
    if ciphertext.len() != ct_full {
        let mut blk = [0u8; 16];
        blk[..ciphertext.len() - ct_full].copy_from_slice(&ciphertext[ct_full..]);
        poly1305_blocks(&mut st, &blk, 1);
    }

    // Lengths block: le64(aad.len()) || le64(ciphertext.len())
    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    poly1305_blocks(&mut st, &lens, 1);

    poly1305_finalize_limbs(st[0], st[1], st[2], st[3], st[4], &pad)
}

/// HChaCha20 subkey derivation (draft-irtf-cfrg-xchacha §2.2).
fn hchacha20_words(key: &[u32; 8], nonce16: &[u8]) -> Zeroizing<[u32; 8]> {
    let mut w = Zeroizing::new([0u32; 16]);
    w[0] = 0x6170_7865;
    w[1] = 0x3320_646e;
    w[2] = 0x7962_2d32;
    w[3] = 0x6b20_6574;
    w[4..12].copy_from_slice(key);
    w[12] = load_le32(&nonce16[0..4]);
    w[13] = load_le32(&nonce16[4..8]);
    w[14] = load_le32(&nonce16[8..12]);
    w[15] = load_le32(&nonce16[12..16]);

    for _ in 0..10 {
        qr(&mut w, 0, 4, 8, 12);
        qr(&mut w, 1, 5, 9, 13);
        qr(&mut w, 2, 6, 10, 14);
        qr(&mut w, 3, 7, 11, 15);
        qr(&mut w, 0, 5, 10, 15);
        qr(&mut w, 1, 6, 11, 12);
        qr(&mut w, 2, 7, 8, 13);
        qr(&mut w, 3, 4, 9, 14);
    }

    let mut subkey = Zeroizing::new([0u32; 8]);
    subkey[0..4].copy_from_slice(&w[0..4]);
    subkey[4..8].copy_from_slice(&w[12..16]);
    subkey
}

/// RFC 8439 ChaCha20-Poly1305 AEAD backed by MIPS32r2 assembly on `mipsel`.
pub struct MipsChaCha20Poly1305 {
    key: Zeroizing<[u32; 8]>,
}

impl MipsChaCha20Poly1305 {
    pub fn new(key: &[u8; KEY_LEN]) -> Self {
        let mut kw = Zeroizing::new([0u32; 8]);
        for (i, w) in kw.iter_mut().enumerate() {
            *w = load_le32(&key[i * 4..i * 4 + 4]);
        }
        Self { key: kw }
    }

    pub fn new_from_slice(key: &[u8]) -> Result<Self, ()> {
        let arr: &[u8; KEY_LEN] = key.try_into().map_err(|_| ())?;
        Ok(Self::new(arr))
    }

    #[inline]
    fn from_words(key: Zeroizing<[u32; 8]>) -> Self {
        Self { key }
    }

    #[inline]
    fn nonce_words(nonce: &[u8; NONCE_LEN]) -> [u32; 3] {
        [
            load_le32(&nonce[0..4]),
            load_le32(&nonce[4..8]),
            load_le32(&nonce[8..12]),
        ]
    }

    pub fn seal_in_place_detached(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        debug_assert!((buf.len() as u64) <= ((u32::MAX as u64) - 1) * 64);
        let nw = Self::nonce_words(nonce);
        let poly_key = chacha20_poly_key_words(&self.key, &nw);
        chacha20_xor_in_place(buf, &self.key, 1, &nw);
        poly1305_aead_tag(&poly_key, aad, buf)
    }

    pub fn open_in_place_detached(
        &self,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), ()> {
        debug_assert!((buf.len() as u64) <= ((u32::MAX as u64) - 1) * 64);
        let nw = Self::nonce_words(nonce);
        let poly_key = chacha20_poly_key_words(&self.key, &nw);
        let computed = poly1305_aead_tag(&poly_key, aad, buf);
        if !bool::from(computed.ct_eq(tag)) {
            return Err(());
        }
        chacha20_xor_in_place(buf, &self.key, 1, &nw);
        Ok(())
    }
}

/// XChaCha20-Poly1305 drop-in replacement for Mieru on `mipsel`.
pub struct MipsXChaCha20Poly1305 {
    key: Zeroizing<[u32; 8]>,
}

impl MipsXChaCha20Poly1305 {
    pub fn new(key: &chacha20poly1305::Key) -> Self {
        let mut kw = Zeroizing::new([0u32; 8]);
        let bytes = key.as_slice();
        for (i, w) in kw.iter_mut().enumerate() {
            *w = load_le32(&bytes[i * 4..i * 4 + 4]);
        }
        Self { key: kw }
    }

    #[inline]
    fn subcipher_and_nonce(&self, nonce: &chacha20poly1305::XNonce) -> (MipsChaCha20Poly1305, [u8; NONCE_LEN]) {
        let nb = nonce.as_slice();
        let subkey = hchacha20_words(&self.key, &nb[0..16]);
        let mut inner_nonce = [0u8; NONCE_LEN];
        inner_nonce[4..12].copy_from_slice(&nb[16..24]);
        (MipsChaCha20Poly1305::from_words(subkey), inner_nonce)
    }

    pub fn encrypt_in_place_detached(
        &self,
        nonce: &chacha20poly1305::XNonce,
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<chacha20poly1305::Tag, ()> {
        let (sub, inner_nonce) = self.subcipher_and_nonce(nonce);
        let tag = sub.seal_in_place_detached(&inner_nonce, aad, buf);
        Ok(tag.into())
    }

    pub fn decrypt_in_place_detached(
        &self,
        nonce: &chacha20poly1305::XNonce,
        aad: &[u8],
        buf: &mut [u8],
        tag: &chacha20poly1305::Tag,
    ) -> Result<(), ()> {
        let (sub, inner_nonce) = self.subcipher_and_nonce(nonce);
        let tag_arr: [u8; TAG_LEN] = (*tag).into();
        sub.open_in_place_detached(&inner_nonce, aad, buf, &tag_arr)
    }
}

/// `rustls` TLS 1.3 ChaCha20-Poly1305 AEAD implementation backed by `MipsChaCha20Poly1305`.
#[cfg(not(feature = "aws-lc"))]
pub(crate) struct MipsTls13ChaCha20Poly1305;

#[cfg(not(feature = "aws-lc"))]
pub(crate) static MIPS_TLS13_CHACHA20_POLY1305: MipsTls13ChaCha20Poly1305 =
    MipsTls13ChaCha20Poly1305;

#[cfg(not(feature = "aws-lc"))]
struct MipsTls13Cipher {
    cipher: MipsChaCha20Poly1305,
    iv: rustls::crypto::cipher::Iv,
}

#[cfg(not(feature = "aws-lc"))]
impl rustls::crypto::cipher::Tls13AeadAlgorithm for MipsTls13ChaCha20Poly1305 {
    fn encrypter(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Box<dyn rustls::crypto::cipher::MessageEncrypter> {
        Box::new(MipsTls13Cipher {
            cipher: MipsChaCha20Poly1305::new_from_slice(key.as_ref())
                .expect("valid ChaCha20-Poly1305 TLS 1.3 key"),
            iv,
        })
    }

    fn decrypter(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Box<dyn rustls::crypto::cipher::MessageDecrypter> {
        Box::new(MipsTls13Cipher {
            cipher: MipsChaCha20Poly1305::new_from_slice(key.as_ref())
                .expect("valid ChaCha20-Poly1305 TLS 1.3 key"),
            iv,
        })
    }

    fn key_len(&self) -> usize {
        KEY_LEN
    }

    fn extract_keys(
        &self,
        key: rustls::crypto::cipher::AeadKey,
        iv: rustls::crypto::cipher::Iv,
    ) -> Result<rustls::ConnectionTrafficSecrets, rustls::crypto::cipher::UnsupportedOperationError>
    {
        Ok(rustls::ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv })
    }
}

#[cfg(not(feature = "aws-lc"))]
impl rustls::crypto::cipher::MessageEncrypter for MipsTls13Cipher {
    fn encrypt(
        &mut self,
        m: rustls::crypto::cipher::OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::OutboundOpaqueMessage, rustls::Error> {
        use rustls::crypto::cipher::{self, OutboundOpaqueMessage, PrefixedPayload};
        let total_len = self.encrypted_payload_len(m.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&m.payload);
        payload.extend_from_slice(&m.typ.to_array());

        let nonce = cipher::Nonce::new(&self.iv, seq).0;
        let aad = cipher::make_tls13_aad(total_len);
        let tag = self
            .cipher
            .seal_in_place_detached(&nonce, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            rustls::ContentType::ApplicationData,
            rustls::ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

#[cfg(not(feature = "aws-lc"))]
impl rustls::crypto::cipher::MessageDecrypter for MipsTls13Cipher {
    fn decrypt<'a>(
        &mut self,
        mut m: rustls::crypto::cipher::InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<rustls::crypto::cipher::InboundPlainMessage<'a>, rustls::Error> {
        use rustls::crypto::cipher;
        let payload = &mut m.payload;
        if payload.len() < TAG_LEN {
            return Err(rustls::Error::DecryptError);
        }
        let plain_len = payload.len() - TAG_LEN;
        let nonce = cipher::Nonce::new(&self.iv, seq).0;
        let aad = cipher::make_tls13_aad(payload.len());
        let mut tag = [0u8; TAG_LEN];
        tag.copy_from_slice(&payload[plain_len..]);

        self.cipher
            .open_in_place_detached(&nonce, &aad, &mut payload[..plain_len], &tag)
            .map_err(|()| rustls::Error::DecryptError)?;
        payload.truncate(plain_len);
        m.into_tls13_unpadded_message()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chacha20poly1305::aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};

    #[test]
    fn rfc8439_section_2_8_2_vector_and_tamper_preservation() {
        let key: [u8; 32] = [
            0x80, 0x81, 0x82, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89, 0x8a, 0x8b, 0x8c, 0x8d,
            0x8e, 0x8f, 0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b,
            0x9c, 0x9d, 0x9e, 0x9f,
        ];
        let nonce: [u8; 12] = [
            0x07, 0x00, 0x00, 0x00, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47,
        ];
        let aad: [u8; 12] = [
            0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7,
        ];
        let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let exp_tag: [u8; 16] = [
            0x1a, 0xe1, 0x0b, 0x59, 0x4f, 0x09, 0xe2, 0x6a, 0x7e, 0x90, 0x2e, 0xcb, 0xd0, 0x60,
            0x06, 0x91,
        ];

        let c = MipsChaCha20Poly1305::new(&key);
        let ref_c = ChaCha20Poly1305::new(&key.into());

        let mut buf = pt.to_vec();
        let mut ref_buf = pt.to_vec();
        let tag = c.seal_in_place_detached(&nonce, &aad, &mut buf);
        let ref_tag: [u8; 16] = ref_c
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut ref_buf)
            .unwrap()
            .into();
        assert_eq!(tag, exp_tag);
        assert_eq!(tag, ref_tag);
        assert_eq!(buf, ref_buf);

        // Tampered tag must fail WITHOUT mutating ciphertext buffer
        let mut bad_tag = tag;
        bad_tag[7] ^= 0x01;
        let ct_snapshot = buf.clone();
        assert!(c.open_in_place_detached(&nonce, &aad, &mut buf, &bad_tag).is_err());
        assert_eq!(buf, ct_snapshot, "failed AEAD open must leave buffer untouched");

        c.open_in_place_detached(&nonce, &aad, &mut buf, &tag)
            .expect("valid open");
        assert_eq!(buf.as_slice(), pt);
    }

    #[test]
    fn matches_rustcrypto_across_lengths_alignments_and_xchacha() {
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut next_u8 = || -> u8 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            (seed >> 33) as u8
        };

        let mut key = [0u8; 32];
        for b in &mut key {
            *b = next_u8();
        }
        let mc = MipsChaCha20Poly1305::new(&key);
        let rc = ChaCha20Poly1305::new(&key.into());
        let mx = MipsXChaCha20Poly1305::new(Key::from_slice(&key));
        let rx = XChaCha20Poly1305::new(Key::from_slice(&key));

        for &len in &[0usize, 1, 3, 15, 16, 17, 31, 32, 63, 64, 65, 127, 128, 255, 1280, 16384] {
            for &aad_len in &[0usize, 1, 13, 16, 33] {
                for align in 0..4usize {
                    let mut nonce = [0u8; 12];
                    for b in &mut nonce {
                        *b = next_u8();
                    }
                    let mut aad = vec![0u8; aad_len];
                    for b in &mut aad {
                        *b = next_u8();
                    }
                    let mut backing = vec![0u8; len + align];
                    for b in &mut backing[align..] {
                        *b = next_u8();
                    }
                    let mut ref_buf = backing[align..].to_vec();

                    let tag = mc.seal_in_place_detached(&nonce, &aad, &mut backing[align..]);
                    let ref_tag: [u8; 16] = rc
                        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &aad, &mut ref_buf)
                        .unwrap()
                        .into();
                    assert_eq!(tag, ref_tag, "tag mismatch len={len} aad={aad_len} align={align}");
                    assert_eq!(&backing[align..], ref_buf.as_slice());

                    mc.open_in_place_detached(&nonce, &aad, &mut backing[align..], &tag)
                        .unwrap();

                    // XChaCha20-Poly1305 check
                    let mut xnonce = [0u8; 24];
                    for b in &mut xnonce {
                        *b = next_u8();
                    }
                    let mut xbuf = backing[align..].to_vec();
                    let mut xref = xbuf.clone();
                    let xtag = mx
                        .encrypt_in_place_detached(XNonce::from_slice(&xnonce), &aad, &mut xbuf)
                        .unwrap();
                    let xreftag = rx
                        .encrypt_in_place_detached(XNonce::from_slice(&xnonce), &aad, &mut xref)
                        .unwrap();
                    assert_eq!(xtag.as_slice(), xreftag.as_slice());
                    assert_eq!(xbuf, xref);
                    mx.decrypt_in_place_detached(
                        XNonce::from_slice(&xnonce),
                        &aad,
                        &mut xbuf,
                        &xtag,
                    )
                    .unwrap();
                    assert_eq!(xbuf, &backing[align..]);
                }
            }
        }
    }

    /// Independent reference Poly1305 over 256-bit (4x u64) arithmetic for boundary verification.
    fn ref_poly1305_aead_tag(poly_key: &[u8; 32], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        // Big-integer mod p = 2^130 - 5 using (lo: u128, hi: u128) where val = hi*2^128 + lo.
        fn add_mod(a: (u128, u128), b: (u128, u128)) -> (u128, u128) {
            let (lo, c) = a.0.overflowing_add(b.0);
            reduce((lo, a.1 + b.1 + c as u128))
        }
        fn reduce(mut x: (u128, u128)) -> (u128, u128) {
            while x.1 >= 4 {
                let q = x.1 >> 2;
                let rem_hi = x.1 & 3;
                let (lo, c) = x.0.overflowing_add(q * 5);
                x = (lo, rem_hi + c as u128);
            }
            // If x >= 2^130 - 5, subtract 2^130 - 5
            if x.1 == 3 && x.0 >= u128::MAX - 4 {
                let (lo, _) = x.0.overflowing_add(5);
                x = (lo, 0);
            }
            x
        }
        fn mul_mod(a: (u128, u128), r: u128) -> (u128, u128) {
            // Split 128-bit limbs into 64-bit limbs to avoid u128 overflow
            let a0 = a.0 as u64 as u128;
            let a1 = (a.0 >> 64) as u128;
            let a2 = a.1;
            let r0 = r as u64 as u128;
            let r1 = (r >> 64) as u128;

            let p0 = a0 * r0;
            let p1 = a0 * r1 + a1 * r0;
            let p2 = a1 * r1 + a2 * r0;
            let p3 = a2 * r1;

            let (lo, c0) = p0.overflowing_add(p1 << 64);
            let hi = (p1 >> 64) + p2 + (p3 << 64) + c0 as u128;
            reduce((lo, hi))
        }

        let mut r_bytes = [0u8; 16];
        r_bytes.copy_from_slice(&poly_key[0..16]);
        r_bytes[3] &= 15;
        r_bytes[7] &= 15;
        r_bytes[11] &= 15;
        r_bytes[15] &= 15;
        r_bytes[4] &= 252;
        r_bytes[8] &= 252;
        r_bytes[12] &= 252;
        let r = u128::from_le_bytes(r_bytes);
        let s = u128::from_le_bytes(poly_key[16..32].try_into().unwrap());

        let mut acc = (0u128, 0u128);
        let mut feed_padded = |data: &[u8]| {
            for chunk in data.chunks(16) {
                let mut blk = [0u8; 16];
                blk[..chunk.len()].copy_from_slice(chunk);
                acc = mul_mod(add_mod(acc, (u128::from_le_bytes(blk), 1)), r);
            }
        };
        feed_padded(aad);
        feed_padded(ct);
        let mut lens = [0u8; 16];
        lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
        lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
        acc = mul_mod(add_mod(acc, (u128::from_le_bytes(lens), 1)), r);
        acc = reduce(acc);
        acc.0.wrapping_add(s).to_le_bytes()
    }

    #[test]
    fn poly1305_full_reduction_boundary_values() {
        // 1. Direct final-reduction boundary cases around p = 2^130 - 5 and h4 = 4
        let zero_pad = [0u32; 4];
        // h = 2^130 - 6 -> stays 2^130 - 6 (low 128 bits = u128::MAX - 5)
        assert_eq!(
            poly1305_finalize_limbs(0xffff_fffa, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff, 3, &zero_pad),
            (u128::MAX - 5).to_le_bytes()
        );
        // h = 2^130 - 5 -> reduces to 0
        assert_eq!(
            poly1305_finalize_limbs(0xffff_fffb, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff, 3, &zero_pad),
            0u128.to_le_bytes()
        );
        // h = 2^130 - 1 -> reduces to 4
        assert_eq!(
            poly1305_finalize_limbs(0xffff_ffff, 0xffff_ffff, 0xffff_ffff, 0xffff_ffff, 3, &zero_pad),
            4u128.to_le_bytes()
        );
        // h = 2^130 (h4 == 4, h0..h3 == 0) -> reduces to 5
        assert_eq!(
            poly1305_finalize_limbs(0, 0, 0, 0, 4, &zero_pad),
            5u128.to_le_bytes()
        );
        // h = 2^130 + 0xffff_ffff (max reachable h4 == 4 state after carry-out from s3) -> reduces to 2^32 + 4
        assert_eq!(
            poly1305_finalize_limbs(0xffff_ffff, 0, 0, 0, 4, &zero_pad),
            ((1u128 << 32) + 4).to_le_bytes()
        );

        // 2. Max clamped r with all-0xFF blocks cross-verified against independent big-int Poly1305
        let poly_key = [0xffu8; 32];
        let data = vec![0xffu8; 16 * 64];
        let tag_mips = poly1305_aead_tag(&poly_key, &data[..17], &data);
        let tag_ref = ref_poly1305_aead_tag(&poly_key, &data[..17], &data);
        assert_eq!(tag_mips, tag_ref);

        // 3. AEAD cross-check with RustCrypto on all-0xFF payload
        let key = [0xeeu8; 32];
        let nonce = [0x11u8; 12];
        let mc = MipsChaCha20Poly1305::new(&key);
        let rc = ChaCha20Poly1305::new(&key.into());
        let mut b1 = vec![0xffu8; 1024];
        let mut b2 = b1.clone();
        let t1 = mc.seal_in_place_detached(&nonce, &[0xffu8; 17], &mut b1);
        let t2: [u8; 16] = rc
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &[0xffu8; 17], &mut b2)
            .unwrap()
            .into();
        assert_eq!(t1, t2);
        assert_eq!(b1, b2);
    }

    #[cfg(not(feature = "aws-lc"))]
    #[test]
    fn tls13_aead_algorithm_roundtrip_and_tamper() {
        use rustls::crypto::cipher::{
            AeadKey, Iv, OutboundChunks, OutboundPlainMessage, Tls13AeadAlgorithm,
        };
        use rustls::{CipherSuite, ContentType, ProtocolVersion, SupportedCipherSuite};

        let raw_key = [0x33u8; 32];
        let raw_iv = [0x77u8; 12];
        assert_eq!(MIPS_TLS13_CHACHA20_POLY1305.key_len(), 32);
        let mut mips_enc =
            MIPS_TLS13_CHACHA20_POLY1305.encrypter(AeadKey::from(raw_key), Iv::new(raw_iv));
        let mut mips_dec =
            MIPS_TLS13_CHACHA20_POLY1305.decrypter(AeadKey::from(raw_key), Iv::new(raw_iv));
        assert!(
            MIPS_TLS13_CHACHA20_POLY1305
                .extract_keys(AeadKey::from(raw_key), Iv::new(raw_iv))
                .is_ok()
        );

        // Cross-verify wire interop against rustls-rustcrypto's TLS13_CHACHA20_POLY1305_SHA256
        let ref_alg = rustls_rustcrypto::provider()
            .cipher_suites
            .into_iter()
            .find_map(|s| match s {
                SupportedCipherSuite::Tls13(s13)
                    if s13.common.suite == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256 =>
                {
                    Some(s13.aead_alg)
                }
                _ => None,
            })
            .expect("rustls-rustcrypto chacha20 suite");
        let mut ref_enc = ref_alg.encrypter(AeadKey::from(raw_key), Iv::new(raw_iv));
        let mut ref_dec = ref_alg.decrypter(AeadKey::from(raw_key), Iv::new(raw_iv));

        let body = b"hello TLS 1.3 MIPS32r2 ASM record payload!";

        // Direction 1: MIPS encrypt -> rustls-rustcrypto decrypt & MIPS decrypt
        let opaque_mips = mips_enc
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::ApplicationData,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(body),
                },
                42,
            )
            .expect("mips encrypt");
        let mut w_ref = opaque_mips.payload.as_ref().to_vec();
        let dec_by_ref = ref_dec
            .decrypt(
                rustls::crypto::cipher::InboundOpaqueMessage::new(
                    opaque_mips.typ,
                    opaque_mips.version,
                    &mut w_ref,
                ),
                42,
            )
            .expect("ref decrypt of mips record");
        assert_eq!(dec_by_ref.typ, ContentType::ApplicationData);
        assert_eq!(dec_by_ref.payload.as_ref(), body);

        // Direction 2: rustls-rustcrypto encrypt -> MIPS decrypt
        let opaque_ref = ref_enc
            .encrypt(
                OutboundPlainMessage {
                    typ: ContentType::Handshake,
                    version: ProtocolVersion::TLSv1_2,
                    payload: OutboundChunks::Single(body),
                },
                99,
            )
            .expect("ref encrypt");
        let mut w_mips = opaque_ref.payload.as_ref().to_vec();
        let dec_by_mips = mips_dec
            .decrypt(
                rustls::crypto::cipher::InboundOpaqueMessage::new(
                    opaque_ref.typ,
                    opaque_ref.version,
                    &mut w_mips,
                ),
                99,
            )
            .expect("mips decrypt of ref record");
        assert_eq!(dec_by_mips.typ, ContentType::Handshake);
        assert_eq!(dec_by_mips.payload.as_ref(), body);

        // Wrong sequence number must fail authentication
        let mut w_bad_seq = opaque_mips.payload.as_ref().to_vec();
        assert!(
            mips_dec
                .decrypt(
                    rustls::crypto::cipher::InboundOpaqueMessage::new(
                        opaque_mips.typ,
                        opaque_mips.version,
                        &mut w_bad_seq,
                    ),
                    43,
                )
                .is_err()
        );

        // Short records (< TAG_LEN and == TAG_LEN with no inner content type byte) must fail
        for short_len in [0usize, 1, TAG_LEN - 1, TAG_LEN] {
            let mut short_wire = vec![0u8; short_len];
            assert!(
                mips_dec
                    .decrypt(
                        rustls::crypto::cipher::InboundOpaqueMessage::new(
                            ContentType::ApplicationData,
                            ProtocolVersion::TLSv1_2,
                            &mut short_wire,
                        ),
                        0,
                    )
                    .is_err(),
                "short record len={short_len} must be rejected"
            );
        }
    }
}
