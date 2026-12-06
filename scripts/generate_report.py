"""Generate an editable Word/Pages report (report.docx) modeled on QuisQuisReport.pdf.

Uses pure Python standard library (zipfile + XML) so it runs directly inside ./env
with zero external package dependencies and produces valid OOXML compatible with
Microsoft Word, Apple Pages, and LibreOffice.
"""

from __future__ import annotations

import os
import zipfile
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple
from xml.sax.saxutils import escape

ROOT_DIR = Path(__file__).resolve().parent.parent
OUT_DOCX = ROOT_DIR / "report.docx"

# Page geometry: US Letter (12240 x 15840 twips), 1 inch (1440 twips) margins
PAGE_W = 12240
PAGE_H = 15840
MARGIN = 1440
CONTENT_W = PAGE_W - 2 * MARGIN  # 9360 twips

FONT_SERIF = "Times New Roman"
FONT_MONO = "Menlo"


def _run_xml(
    text: str,
    *,
    bold: bool = False,
    italic: bool = False,
    underline: bool = False,
    font: str = FONT_SERIF,
    size_half_pt: int = 22,
    color: str = "111111",
) -> str:
    rpr_parts = [
        f'<w:rFonts w:ascii="{font}" w:hAnsi="{font}" w:cs="{font}"/>',
        f'<w:sz w:val="{size_half_pt}"/>',
        f'<w:szCs w:val="{size_half_pt}"/>',
        f'<w:color w:val="{color}"/>',
    ]
    if bold:
        rpr_parts.append("<w:b/>")
    if italic:
        rpr_parts.append("<w:i/>")
    if underline:
        rpr_parts.append('<w:u w:val="single"/>')
    rpr = "<w:rPr>" + "".join(rpr_parts) + "</w:rPr>"
    return f'<w:r>{rpr}<w:t xml:space="preserve">{escape(text)}</w:t></w:r>'


def _paragraph_xml(
    runs: Sequence[str],
    *,
    align: str = "both",
    space_before: int = 0,
    space_after: int = 120,
    line: int = 276,
    left_indent: int = 0,
    hanging: int = 0,
    keep_next: bool = False,
    keep_lines: bool = False,
    shading_fill: str | None = None,
    border_box: bool = False,
) -> str:
    ppr = [
        f'<w:spacing w:before="{space_before}" w:after="{space_after}" w:line="{line}" w:lineRule="auto"/>',
        f'<w:jc w:val="{align}"/>',
    ]
    if left_indent or hanging:
        ppr.append(f'<w:ind w:left="{left_indent}" w:hanging="{hanging}"/>')
    if keep_next:
        ppr.append("<w:keepNext/>")
    if keep_lines:
        ppr.append("<w:keepLines/>")
    if border_box:
        ppr.append(
            '<w:pBdr>'
            '<w:top w:val="single" w:sz="4" w:space="4" w:color="CCCCCC"/>'
            '<w:left w:val="single" w:sz="12" w:space="8" w:color="4A607A"/>'
            '<w:bottom w:val="single" w:sz="4" w:space="4" w:color="CCCCCC"/>'
            '<w:right w:val="single" w:sz="4" w:space="4" w:color="CCCCCC"/>'
            '</w:pBdr>'
        )
    if shading_fill:
        ppr.append(f'<w:shd w:val="clear" w:color="auto" w:fill="{shading_fill}"/>')
    return "<w:p><w:pPr>" + "".join(ppr) + "</w:pPr>" + "".join(runs) + "</w:p>"


def h1(title: str, space_before: int = 220) -> str:
    return _paragraph_xml(
        [_run_xml(title, bold=True, underline=True, size_half_pt=26, color="000000")],
        align="left",
        space_before=space_before,
        space_after=100,
        keep_next=True,
    )


def h2(title: str) -> str:
    return _paragraph_xml(
        [_run_xml(title, bold=True, size_half_pt=23, color="111111")],
        align="left",
        space_before=160,
        space_after=80,
        keep_next=True,
    )


def para(segments: Sequence[Tuple[str, dict]], space_after: int = 120) -> str:
    runs = [_run_xml(txt, **kwargs) for txt, kwargs in segments]
    return _paragraph_xml(runs, align="both", space_after=space_after)


def text_para(text: str, space_after: int = 120) -> str:
    return para([(text, {})], space_after=space_after)


def bullet(lead: str, body: str, space_after: int = 80) -> str:
    runs = [
        _run_xml("•  ", bold=True),
        _run_xml(lead, bold=True),
        _run_xml(body),
    ]
    return _paragraph_xml(
        runs,
        align="both",
        left_indent=360,
        hanging=220,
        space_after=space_after,
    )


def numbered_item(num: str, lead: str, body: str, space_after: int = 80) -> str:
    runs = [
        _run_xml(f"{num}  ", bold=True),
        _run_xml(lead, bold=True),
        _run_xml(body),
    ]
    return _paragraph_xml(
        runs,
        align="both",
        left_indent=360,
        hanging=260,
        space_after=space_after,
    )


def code_block(code: str) -> str:
    lines = code.strip("\n").split("\n")
    runs: List[str] = []
    for idx, ln in enumerate(lines):
        runs.append(_run_xml(ln, font=FONT_MONO, size_half_pt=17, color="1E293B"))
        if idx < len(lines) - 1:
            runs.append("<w:r><w:br/></w:r>")
    return _paragraph_xml(
        runs,
        align="left",
        space_before=60,
        space_after=140,
        line=240,
        left_indent=180,
        keep_lines=True,
        shading_fill="F7F9FB",
        border_box=True,
    )


def table_xml(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    col_widths: Sequence[int],
    mono_cols: Iterable[int] = (),
) -> str:
    mono_set = set(mono_cols)
    grid = "".join(f'<w:gridCol w:w="{w}"/>' for w in col_widths)
    tbl_pr = (
        '<w:tblPr>'
        f'<w:tblW w:w="{sum(col_widths)}" w:type="dxa"/>'
        '<w:tblBorders>'
        '<w:top w:val="single" w:sz="6" w:space="0" w:color="444444"/>'
        '<w:bottom w:val="single" w:sz="6" w:space="0" w:color="444444"/>'
        '<w:insideH w:val="single" w:sz="4" w:space="0" w:color="CCCCCC"/>'
        '<w:left w:val="none"/><w:right w:val="none"/><w:insideV w:val="none"/>'
        '</w:tblBorders>'
        '<w:tblCellMar>'
        '<w:top w:w="80" w:type="dxa"/><w:bottom w:w="80" w:type="dxa"/>'
        '<w:left w:w="100" w:type="dxa"/><w:right w:w="100" w:type="dxa"/>'
        '</w:tblCellMar>'
        '</w:tblPr>'
    )

    def make_row(cells: Sequence[str], is_header: bool) -> str:
        tr_pr = '<w:trPr><w:cantSplit/>' + ("<w:tblHeader/>" if is_header else "") + "</w:trPr>"
        tc_xml = []
        for idx, (val, w) in enumerate(zip(cells, col_widths)):
            shd = '<w:shd w:val="clear" w:color="auto" w:fill="EFEFEF"/>' if is_header else ""
            tc_pr = f'<w:tcPr><w:tcW w:w="{w}" w:type="dxa"/>{shd}</w:tcPr>'
            use_mono = (not is_header) and (idx in mono_set)
            run = _run_xml(
                val,
                bold=is_header,
                font=FONT_MONO if use_mono else FONT_SERIF,
                size_half_pt=17 if use_mono else 19,
            )
            p = _paragraph_xml([run], align="left", space_after=0, line=240)
            tc_xml.append(f"<w:tc>{tc_pr}{p}</w:tc>")
        return f"<w:tr>{tr_pr}{''.join(tc_xml)}</w:tr>"

    body_rows = [make_row(headers, True)] + [make_row(r, False) for r in rows]
    return f"<w:tbl>{tbl_pr}<w:tblGrid>{grid}</w:tblGrid>{''.join(body_rows)}</w:tbl>"


def _header_xml(text: str) -> str:
    p = _paragraph_xml(
        [_run_xml(text, size_half_pt=20, color="333333")],
        align="left",
        space_after=0,
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:hdr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"{p}</w:hdr>"
    )


def _footer_xml(left_label: str = "") -> str:
    # Two-column borderless table or tab-stopped paragraph for left label + centered page number
    ppr = (
        '<w:pPr>'
        '<w:tabs>'
        f'<w:tab w:val="center" w:pos="{CONTENT_W // 2}"/>'
        f'<w:tab w:val="right" w:pos="{CONTENT_W}"/>'
        '</w:tabs>'
        '<w:spacing w:before="0" w:after="0"/>'
        '</w:pPr>'
    )
    left_run = _run_xml(left_label, size_half_pt=18, color="444444") if left_label else ""
    page_field = (
        '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>'
        '<w:sz w:val="20"/></w:rPr><w:tab/></w:r>'
        '<w:r><w:fldChar w:fldCharType="begin"/></w:r>'
        '<w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>'
        '<w:r><w:fldChar w:fldCharType="separate"/></w:r>'
        '<w:r><w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman"/>'
        '<w:sz w:val="20"/></w:rPr><w:t>1</w:t></w:r>'
        '<w:r><w:fldChar w:fldCharType="end"/></w:r>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:p>{ppr}{left_run}{page_field}</w:p></w:ftr>"
    )


def build_document_body() -> str:
    blocks: List[str] = []

    # Title banner (optional clean subtle subtitle line above Section 1, matching academic assignment style)
    blocks.append(h1("1. Aim & Problem Statement", space_before=0))
    blocks.append(
        text_para(
            "Standard pseudonymous cryptocurrencies such as Bitcoin expose complete transaction graphs on a public "
            "ledger, enabling clustering heuristics to link addresses to real-world identities. Existing privacy-preserving "
            "cryptocurrencies address this linkage but introduce significant architectural trade-offs:"
        )
    )
    blocks.append(
        bullet(
            "Monotonic UTXO Bloat: ",
            "In systems such as Monero and Zcash, observers cannot determine whether an unspent transaction output "
            "(UTXO) was genuinely spent or merely referenced as a decoy in a ring signature or shielded pool. "
            "Consequently, spent outputs can never be pruned, forcing full nodes to store a monotonically growing state indefinitely.",
        )
    )
    blocks.append(
        bullet(
            "Trusted Setup & Proving Overhead: ",
            "zk-SNARK constructions require a structured common reference string generated via a multi-party computation "
            "(MPC) ceremony, alongside non-falsifiable knowledge-of-exponent assumptions and memory-intensive proving.",
        )
    )
    blocks.append(
        bullet(
            "Intersection Attacks & Latency: ",
            "Repeated address appearances in ring signatures have enabled empirical linkability attacks, whereas overlay "
            "tumblers require multi-party coordination and incur high transaction latency.",
        )
    )
    blocks.append(
        para(
            [
                ("Aim: ", {"bold": True}),
                (
                    "This project presents a complete Python implementation (",
                    {},
                ),
                ("qq", {"font": FONT_MONO, "size_half_pt": 20}),
                (
                    ") of Quisquis, based on the protocol designed by Fauzi, Meiklejohn, Mercer, and Orlandi (2019). "
                    "The implementation provides provably secure transaction anonymity, plausible deniability, and theft "
                    "prevention under standard Decisional Diffie-Hellman (DDH) and Discrete Logarithm (DL) assumptions—with "
                    "no trusted setup and a non-monotonic UTXO set in which every address appears on-chain at most twice "
                    "(once as a transaction output and once as a transaction input).",
                    {},
                ),
            ]
        )
    )

    # Section 2
    blocks.append(h1("2. Features & Cryptographic Guarantees"))
    blocks.append(
        bullet(
            "Updatable Public Keys (UPK): ",
            "Public keys pk = (g_i, h_i) can be publicly randomized to pk^τ without knowledge of the secret key sk, "
            "making updated keys computationally indistinguishable from freshly generated keys under DDH.",
        )
    )
    blocks.append(
        bullet(
            "Hidden Balances & Homomorphic Commitments: ",
            "Account balances are stored as ElGamal-in-the-exponent commitments (g_i^r, g^v · h_i^r), allowing senders "
            "to redistribute wealth across participants and anonymity decoys without decrypting decoy balances.",
        )
    )
    blocks.append(
        bullet(
            "Non-Monotonic UTXO Pruning: ",
            "Every validated transaction removes all n input accounts from the active UTXO set and inserts n freshly "
            "updated output accounts, achieving zero net UTXO growth per regular transaction.",
        )
    )
    blocks.append(
        bullet(
            "Plausible Deniability & Zero Coordination: ",
            "Senders unilaterally select eligible UTXOs as anonymity decoys without requiring interaction from recipients "
            "or decoy owners, eliminating coordination latency and preventing intersection attacks.",
        )
    )
    blocks.append(
        bullet(
            "Transparent Setup & Standard Assumptions: ",
            "All system parameters, Pedersen generators, and Fiat-Shamir challenges are derived deterministically via "
            "cryptographic SHA-256 hashing in the random oracle model.",
        )
    )

    # Section 3
    blocks.append(h1("3. Theoretical Foundations: Quisquis Protocol Components"))
    blocks.append(
        text_para(
            "This section summarizes each theoretical component of the Quisquis protocol (Fauzi et al., 2019) "
            "implemented in the system."
        )
    )
    blocks.append(h2("3.1 Cryptographic Primitives & Commitments"))
    blocks.append(
        text_para(
            "Quisquis operates in a prime-order group (G, g, p) where the DDH assumption holds. Public-coin special "
            "honest-verifier zero-knowledge (SHVZK) arguments of knowledge are converted into non-interactive zero-knowledge "
            "(NIZK) arguments using the Fiat-Shamir heuristic in the random oracle model. Two commitment schemes are used:"
        )
    )
    blocks.append(
        bullet(
            "ElGamal-in-the-Exponent Commitments (Commit): ",
            "Relative to a public key pk = (g_i, h_i), committing to a value v with randomness r produces "
            "com = (c, d) = (g_i^r, g^v · h_i^r). This scheme is unconditionally binding, computationally hiding, "
            "key-anonymous, and additively homomorphic.",
        )
    )
    blocks.append(
        bullet(
            "Extended Pedersen Commitments (XCom): ",
            "Commits to a vector a = (a_1, ..., a_n) in a single group element C = g_bar^r · Π_i g_bar_i^{a_i}, "
            "enabling compact vector proofs inside the Bayer-Groth shuffle argument.",
        )
    )

    blocks.append(h2("3.2 Updatable Public Keys (UPK)"))
    blocks.append(
        text_para(
            "An Updatable Public Key scheme consists of four algorithms: Gen(1^κ) samples r, sk ← F_p* and outputs "
            "pk = (g^r, g^{r·sk}); Update({pk_i}) samples τ ← F_p* and computes pk'_i = pk_i^τ = (g_i^τ, h_i^τ); "
            "VerifyKP(pk, sk) checks (g')^sk = h'; and VerifyUpdate(pk', pk, τ) checks Update(pk; τ) = pk'. "
            "Under DDH, Update(pk) is indistinguishable from a freshly generated key, and under DL, an adversary cannot "
            "forge both a valid secret key sk' and update randomness τ for an honestly generated key."
        )
    )

    blocks.append(h2("3.3 Updatable Accounts & Wealth-Redistribution Model"))
    blocks.append(
        text_para(
            "An account is a pair acct = (pk, com) binding a UPK pseudonym to a committed balance bl ∈ V. Using "
            "VerifyCom(pk, com, sk, v) (which checks VerifyKP(pk, sk) = 1 and d = g^v · c^sk), an account owner can "
            "verify their balance even after another user updates their key and commitment. Rather than modeling a "
            "transaction as a single sender-to-recipient coin transfer, Quisquis models transactions as wealth "
            "redistribution among participants P (whose balances change by v_i with Σ v_i = 0, or f + Σ v_i = 0 with "
            "fee f) mixed with an anonymity set A (whose balances change by 0), guaranteeing anonymity and theft prevention."
        )
    )

    blocks.append(h2("3.4 Transaction Lifecycle & UTXO Replacement"))
    blocks.append(
        text_para(
            "In Trans, a sender selects n - t eligible decoy accounts A, forms inputs = P ∪ A in canonical lexicographical "
            "order, updates all n accounts via UpdateAcct, and outputs a canonically ordered shuffled list outputs "
            "together with a NIZK proof π. Verify checks that all tx.inputs are currently unspent in the UTXO set and "
            "validates π. Upon confirmation, all tx.inputs are popped from the UTXO set and replaced by tx.outputs. "
            "The protocol also supports CreateAcct (creating a zero-balance account from a recipient's long-term key), "
            "DestroyAcct (pruning zero-balance accounts), and public mining fees (f + Σ v_i = 0)."
        )
    )

    blocks.append(h2("3.5 Zero-Knowledge Proof System (Σ = Σ_1 ∧ Σ_2 ∧ Σ_3)"))
    blocks.append(
        text_para(
            "To prove transaction validity without exposing which accounts are senders, recipients, or decoys, Quisquis "
            "splits the relation into three conjoined arguments using auxiliary functions (CreateDelta, VerifyDelta, "
            "VerifyNonNegative, UpdateDelta, VerifyUD):"
        )
    )
    blocks.append(
        bullet(
            "Stage 1 Shuffle (Σ_1 = Σ_sh(ψ_1)): ",
            "Proves that inputs' is a valid updated permutation of inputs placing the sender at index 0, recipients at "
            "1..t-1, and decoys at t..n-1. The Bayer-Groth shuffle combines multi-exponentiation (π_MExp), product "
            "(π_prod), Hadamard (π_Had), and valid-update (Σ_vu) sub-arguments.",
        )
    )
    blocks.append(
        bullet(
            "Core Validity (Σ_2): ",
            "Proves VerifyUD (correct delta application), Σ_zero (decoys have zero balance change), Σ_Com (delta "
            "commitments under account keys match global-key commitments summing to -fee · g), Σ_Com,sk (sender knows sk "
            "and remaining balance), and batched Bulletproofs (Σ_range) proving non-negative recipient amounts and sender remaining balance.",
        )
    )
    blocks.append(
        bullet(
            "Stage 2 Shuffle (Σ_3 = Σ_sh(ψ_2)): ",
            "Proves that outputs is a uniformly random updated permutation of outputs'.",
        )
    )

    # Section 4
    blocks.append(h1("4. Tech Stack & System Architecture"))
    blocks.append(
        text_para(
            "The implementation of Quisquis is engineered in Python 3.10+ (verified on Python 3.14 inside ./env) using "
            "pure-Python Extended Twisted Edwards (X, Y, Z, T) arithmetic on the prime-order Ed25519 subgroup (with "
            "optional PyNaCl acceleration), SHA-256 for Fiat-Shamir transcripts, and a modular architecture mapping "
            "directly to the formal specification in Fauzi et al. (2019)."
        )
    )
    blocks.append(
        table_xml(
            ["Module / Path", "Paper Reference", "Responsibility in Implementation"],
            [
                [
                    "qq/crypto/group.py",
                    "Section 2.1, 3.2",
                    "Prime-order Ed25519 subgroup (p = 2^252 + 27742317777372353535851937790883648493) with torsion checks & hash_to_point.",
                ],
                [
                    "qq/crypto/commitment.py",
                    "Section 2.3, 6.2.1",
                    "ElGamal-in-the-exponent commitments (ElGamalCommitment) and Extended Pedersen vector commitments (ExtendedPedersenKey).",
                ],
                [
                    "qq/crypto/transcript.py",
                    "Section 2.2, App. C",
                    "Domain-separated SHA-256 Fiat-Shamir transcript converting interactive SHVZK arguments into NIZKs.",
                ],
                [
                    "qq/upk.py",
                    "Section 3.1, 3.2",
                    "PublicKey, KeyPair, update(), verify_key_pair(), and verify_update().",
                ],
                [
                    "qq/account.py",
                    "Section 4.1, 5.2.4, 6.1",
                    "Account(pk, com), gen_account(), update_account(), create_delta(), update_delta(), verify_ud(), create_acct(), destroy_acct().",
                ],
                [
                    "qq/proofs/shuffle.py",
                    "Section 6.2.1, Fig. 1",
                    "Five-round Bayer-Groth shuffle (Σ_sh) using HadamardProof, ProductProof, MultiExpProof, and SigmaVUProof.",
                ],
                [
                    "qq/proofs/bulletproofs.py",
                    "Section 6.2.2",
                    "Batched Bünz et al. (2018) range proofs (Σ_range) with recursive O(log_2 K) inner-product argument (k_bits = 32).",
                ],
                [
                    "qq/proofs/sigma_*.py",
                    "Appendix B.1–B.4",
                    "sigma_vu.py, sigma_zero.py, sigma_com.py, and sigma_com_sk.py zero-knowledge sub-protocols.",
                ],
                [
                    "qq/transaction.py",
                    "Section 5.2, 6.2",
                    "SystemParameters, Transaction, create_transaction(), and verify_transaction() with public fee support.",
                ],
                [
                    "qq/blockchain.py & wallet.py",
                    "Section 5.2.3–5.2.6",
                    "Block mining, non-monotonic UTXO replacement/pruning, coinbase rewards, and BSGS wallet balance recovery.",
                ],
            ],
            col_widths=[2500, 1750, 5110],
            mono_cols=[0],
        )
    )

    # Section 5
    blocks.append(h1("5. Core Cryptographic Elements & Code Walkthrough"))
    blocks.append(h2("5.1 Prime-Order Group & Extended Pedersen Commitments"))
    blocks.append(
        text_para(
            "In qq/crypto/group.py, points and scalars are wrapped in Point and Scalar classes backed by Ed25519 "
            "arithmetic over Extended Twisted Edwards coordinates (X, Y, Z, T). Deserialization strictly verifies "
            "prime-order subgroup membership (p · P == identity) so small-order torsion components cannot break DDH, "
            "while hash_to_point clears the cofactor 8 deterministically. Two commitment schemes live in "
            "qq/crypto/commitment.py: ElGamalCommitment for hidden account balances and ExtendedPedersenKey (XCom) "
            "for compact vector commitments in the Bayer-Groth shuffle."
        )
    )
    blocks.append(h2("5.2 Updatable Public Keys (qq/upk.py)"))
    blocks.append(
        text_para(
            "PublicKey stores (g_i, h_i) and exposes update(tau) to compute (g_i^τ, h_i^τ) publicly without "
            "knowledge of sk, ensuring updated keys remain unlinkable to their predecessors while still passing verify_key_pair(sk)."
        )
    )
    blocks.append(
        code_block(
            """# qq/upk.py
@dataclass(frozen=True)
class PublicKey:
    g_i: Point
    h_i: Point

    def update(self, tau: Optional[Scalar] = None) -> Tuple["PublicKey", Scalar]:
        if tau is None:
            tau = Scalar.random(non_zero=True)
        if tau.is_zero():
            raise ValueError("UPK update randomness tau must be non-zero")
        return PublicKey(self.g_i * tau, self.h_i * tau), tau"""
        )
    )

    blocks.append(h2("5.3 Updatable Accounts & Homomorphic Updates (qq/account.py)"))
    blocks.append(
        text_para(
            "Each serialized Account acct = (pk, com) occupies exactly 128 bytes (four 32-byte compressed Ed25519 points). "
            "In qq/account.py, update_account() re-randomizes the public key by τ and homomorphically shifts the ElGamal "
            "commitment by randomness ρ and balance delta delta_v without requiring the owner's secret key:"
        )
    )
    blocks.append(
        code_block(
            """# qq/account.py
def update_account(
    acct: Account,
    delta_v: int = 0,
    tau: Optional[Scalar] = None,
    rho: Optional[Scalar] = None,
    g_base: Optional[Point] = None,
) -> Tuple[Account, Scalar, Scalar]:
    if g_base is None:
        g_base = Point.generator()
    if tau is None:
        tau = Scalar.random(non_zero=True)
    if rho is None:
        rho = Scalar.random()

    pk_prime, _ = acct.pk.update(tau)
    c_new = acct.com.c + (acct.pk.g_i * rho)
    d_new = acct.com.d + (acct.pk.h_i * rho)
    if delta_v != 0:
        dv_scalar = Scalar(delta_v) if delta_v > 0 else -Scalar(-delta_v)
        d_new = d_new + (g_base * dv_scalar)
    return Account(pk=pk_prime, com=ElGamalCommitment(c_new, d_new)), tau, rho"""
        )
    )

    blocks.append(h2("5.4 Two-Stage Bayer-Groth Shuffle Argument (qq/proofs/shuffle.py)"))
    blocks.append(
        text_para(
            "In qq/proofs/shuffle.py, prove_shuffle() implements the five-round Bayer-Groth protocol adapted for Quisquis "
            "accounts: Round 1 commits to the 1-indexed permutation ψ in C_A and key-update exponents τ in C_τ; "
            "Round 3 commits to b = (x^{ψ(i)}) and b' = (x^{ψ(i)} / τ_i) and binds b' ◦ τ = b via HadamardProof; "
            "Round 5 proves the permutation polynomial Π e_i = Π (y·i + x^i - z) via ProductProof, proves the DDH "
            "tuple (G, H, G', H') under shared ρ via SigmaVUProof, and binds the shuffled public keys and commitments "
            "via two MultiExpProof sub-arguments."
        )
    )

    blocks.append(h2("5.5 Sigma Sub-Protocols & Bulletproofs Range Proofs"))
    blocks.append(
        text_para(
            "For the ordered intermediate lists inputs' and outputs', Σ_2 proves four core statements:"
        )
    )
    blocks.append(
        bullet(
            "VerifyUD (qq/account.py): ",
            "Deterministic check that outputs'_i.com = inputs'_i.com · acct_{δ,i}.com with matching public keys.",
        )
    )
    blocks.append(
        bullet(
            "Sigma_zero (qq/proofs/sigma_zero.py): ",
            "Proves knowledge of r_i for decoy indices i ∈ [t, n-1] such that outputs'_i is a zero-value "
            "re-randomization of inputs'_i (reducing to Sigma_vu on com_out - com_in).",
        )
    )
    blocks.append(
        bullet(
            "Sigma_Com (qq/proofs/sigma_com.py): ",
            "Proves that acct_delta[i] (under pk_i) and acct_epsilon[i] (under global key (g, h)) commit to the "
            "same value v'_i, while verifying value conservation Σ v'_i + fee = 0.",
        )
    )
    blocks.append(
        bullet(
            "Sigma_Com,sk & Bulletproofs (sigma_com_sk.py, bulletproofs.py): ",
            "Proves sender ownership of sk and transfers the sender's remaining balance bl_s + v'_0 into a global-key "
            "commitment sender_bal_epsilon, then proves non-negativity v ∈ [0, 2^32 - 1] across all t amounts via "
            "batched Bünz et al. (2018) Bulletproofs with O(log_2(m·K)) inner-product halving.",
        )
    )

    blocks.append(h2("5.6 Transaction Lifecycle & Mining Fees (qq/transaction.py)"))
    blocks.append(
        text_para(
            "qq/transaction.py orchestrates create_transaction() and verify_transaction(). Extending Section 5.2.5 of "
            "the paper, the implementation supports public mining fees by checking that the global-key delta commitments "
            "sum to -fee · g while the blinding randomness cancels identically:"
        )
    )
    blocks.append(
        code_block(
            """# qq/transaction.py (verify_transaction excerpt)
sum_c = Point.identity()
sum_d = Point.identity()
for ae in proof.acct_epsilon:
    if ae.pk.g_i != params.g_base or ae.pk.h_i != params.h_pub:
        return False
    sum_c = sum_c + ae.com.c
    sum_d = sum_d + ae.com.d
if not sum_c.is_identity():
    return False
expected_sum_d = -(params.g_base * Scalar(tx.fee)) if tx.fee > 0 else Point.identity()
if sum_d != expected_sum_d:
    return False"""
        )
    )

    blocks.append(h2("5.7 Non-Monotonic UTXO Blockchain & Wallet BSGS Scanning"))
    blocks.append(
        text_para(
            "In qq/blockchain.py, mine_block() enforces the defining property of Quisquis: every consumed input account "
            "is popped from self.utxo and replaced by the freshly shuffled output accounts. Meanwhile, qq/wallet.py "
            "scans each transaction by checking if any owned account appears in tx.inputs, locating its updated twin "
            "in tx.outputs via verify_key_pair(sk), fast-pathing unchanged decoy updates, and recovering changed "
            "balances via Baby-Step Giant-Step (solve_dlog_bsgs) on P_bal = d - c^sk = g^v:"
        )
    )
    blocks.append(
        code_block(
            """# qq/blockchain.py (mine_block) & qq/wallet.py (scan_transaction)
for inp in tx.inputs:
    self.utxo.pop(inp.to_bytes(), None)
for out in tx.outputs:
    self.utxo[out.to_bytes()] = out

if matched_output.verify_account(old_rec.secret_key, old_rec.balance, g_base=self.params.g_base):
    new_rec = WalletAccountRecord(
        account=matched_output, secret_key=old_rec.secret_key,
        balance=old_rec.balance, label=f"{base_label} (decoy update)"
    )
else:
    p_bal = matched_output.com.d - (matched_output.com.c * old_rec.secret_key)
    new_v = solve_dlog_bsgs(p_bal, self.params.g_base, max_val=max_dlog)"""
        )
    )

    # Section 6
    blocks.append(h1("6. Implementation Phases, Operational Flow & Verification"))
    blocks.append(
        text_para("The system was engineered and verified across three incremental phases:")
    )
    blocks.append(
        numbered_item(
            "1.",
            "Phase 1 — Algebraic Primitives & Accounts: ",
            "Prime-order Ed25519 subgroup arithmetic (group.py), ElGamal and Extended Pedersen commitments "
            "(commitment.py), Fiat-Shamir transcripts (transcript.py), and Updatable Public Keys and Accounts "
            "(upk.py, account.py) including CreateAcct/DestroyAcct.",
        )
    )
    blocks.append(
        numbered_item(
            "2.",
            "Phase 2 — Zero-Knowledge Proof Engine: ",
            "Sigma sub-protocols (sigma_vu.py, sigma_zero.py, sigma_com.py, sigma_com_sk.py), batched 32-bit "
            "Bulletproofs range proofs (bulletproofs.py), and the five-round Bayer-Groth shuffle (shuffle.py).",
        )
    )
    blocks.append(
        numbered_item(
            "3.",
            "Phase 3 — Ledger, Wallet & CLI: ",
            "Transaction orchestration (transaction.py), non-monotonic UTXO blockchain with coinbase rewards and "
            "first-come-first-serve mempool conflict checks (blockchain.py), BSGS wallet scanner (wallet.py), and CLI "
            "demo/benchmarks (cli.py), verified by a 22-test unittest suite across tests/.",
        )
    )

    blocks.append(h2("6.1 How It Happens: Operational Process Flow"))
    blocks.append(
        bullet(
            "Step 1 — Transaction Creation: ",
            "The sender selects recipients and n - t eligible UTXOs as decoys, sorts inputs canonically, executes Stage 1 "
            "shuffle (Σ_1) to align sender at index 0, recipients at 1..t-1, and decoys at t..n-1, computes homomorphic "
            "balance deltas (create_delta / update_delta), generates Σ_2 (decoy invariance Σ_zero, delta equality Σ_Com, "
            "sender ownership Σ_Com,sk, and batched Bulletproofs Σ_range), and executes Stage 2 random shuffle (Σ_3) to "
            "produce canonically sorted outputs.",
        )
    )
    blocks.append(
        bullet(
            "Step 2 — Verification & Non-Monotonic UTXO Replacement: ",
            "Validators confirm all tx.inputs exist in the active UTXO dictionary and have no mempool conflict, check "
            "canonical ordering, verify VerifyUD and fee conservation on acct_epsilon, validate Σ_1 ∧ Σ_2 ∧ Σ_3, pop all "
            "tx.inputs from self.utxo, and insert all tx.outputs—keeping the active UTXO count constant.",
        )
    )
    blocks.append(
        bullet(
            "Step 3 — Recipient & Decoy Wallet Scanning: ",
            "Wallets monitor tx.inputs for owned accounts, locate the updated twin in tx.outputs via verify_key_pair(sk), "
            "confirm unchanged decoy updates in O(1) via verify_account, or recover modified balances via BSGS on g^v.",
        )
    )

    blocks.append(h2("6.2 Experimental Verification & Benchmarks"))
    blocks.append(
        text_para(
            "Running ./env/bin/python -m unittest discover -s tests -v passed all 22 automated tests in 12.835s "
            "(including negative/tampered checks for small-order torsion points, invalid fees, tampered shuffle "
            "outputs, double-spends, and out-of-range Bulletproofs). Running ./env/bin/python -m qq.cli demo confirmed "
            "genesis UTXO initialization (6 accounts), an anonymous Alice → Bob payment (n = 5, fee = 5, 10,256 bytes, "
            "1533.6 ms prove / 512.9 ms verify), non-monotonic replacement + coinbase minting (7 UTXOs), and UTXO "
            "expansion/pruning via CreateAcct (8 UTXOs) and DestroyAcct (7 UTXOs). Table 2 reports benchmark averages "
            "(2 runs per ring size, K = 32-bit Bulletproofs, pure-Python Ed25519 backend):"
        )
    )
    blocks.append(
        table_xml(
            ["Total Accounts (n)", "Prove Time (ms)", "Verify Time (ms)", "Tx Size (bytes)", "Proof Size (bytes)"],
            [
                ["4", "1,432.6", "464.9", "8,784", "7,752"],
                ["8", "1,700.9", "667.7", "14,672", "12,616"],
                ["16", "2,294.0", "1,081.4", "26,448", "22,344"],
            ],
            col_widths=[1800, 1890, 1890, 1890, 1890],
        )
    )

    # Section 7
    blocks.append(h1("7. Use Cases & Conclusion"))
    blocks.append(
        para(
            [
                ("Use Cases: ", {"bold": True}),
                (
                    "The Quisquis architecture is well-suited for privacy-preserving payment networks where full-node "
                    "UTXO storage must remain bounded, institutional settlements requiring confidential amounts without "
                    "trusted-setup ceremonies, and cryptographic testbeds studying DDH-based zero-knowledge shuffles.",
                    {},
                ),
            ]
        )
    )
    blocks.append(
        para(
            [
                ("Conclusion: ", {"bold": True}),
                (
                    "This project successfully implements the Quisquis anonymous cryptocurrency protocol in Python (qq), "
                    "integrating updatable public keys, ElGamal-in-the-exponent balance commitments, two-stage Bayer-Groth "
                    "shuffles, batched Bulletproofs range proofs, mining-fee conservation, non-monotonic UTXO pruning, "
                    "and BSGS wallet scanning. Verified by a 22-test automated suite and live CLI benchmarks, the "
                    "implementation demonstrates that strong cryptographic anonymity and plausible deniability can be "
                    "achieved alongside a compact, non-monotonic UTXO set.",
                    {},
                ),
            ]
        )
    )

    # Section 8
    blocks.append(h1("8. References"))
    blocks.append(
        numbered_item(
            "1.",
            "",
            'P. Fauzi, S. Meiklejohn, R. Mercer, and C. Orlandi, "Quisquis: A New Design for Anonymous Cryptocurrencies," Cryptology ePrint Archive / ASIACRYPT 2019.',
            space_after=60,
        )
    )
    blocks.append(
        numbered_item(
            "2.",
            "",
            'S. Bayer and J. Groth, "Efficient Zero-Knowledge Argument for Correctness of a Shuffle," EUROCRYPT 2012.',
            space_after=60,
        )
    )
    blocks.append(
        numbered_item(
            "3.",
            "",
            'B. Bünz, J. Bootle, D. Boneh, A. Poelstra, P. Wuille, and G. Maxwell, "Bulletproofs: Short Proofs for Confidential Transactions and More," IEEE S&P 2018.',
            space_after=60,
        )
    )
    blocks.append(
        numbered_item(
            "4.",
            "",
            "Implementation Source Code: Local CYMC301 Quisquis repository (qq/ package, tests/, and scripts/generate_report.py).",
            space_after=60,
        )
    )

    sect_pr = (
        '<w:sectPr>'
        '<w:headerReference w:type="default" r:id="rId1"/>'
        '<w:footerReference w:type="default" r:id="rId2"/>'
        '<w:headerReference w:type="first" r:id="rId3"/>'
        '<w:footerReference w:type="first" r:id="rId4"/>'
        f'<w:pgSz w:w="{PAGE_W}" w:h="{PAGE_H}"/>'
        f'<w:pgMar w:top="{MARGIN}" w:right="{MARGIN}" w:bottom="{MARGIN}" w:left="{MARGIN}" '
        'w:header="720" w:footer="720" w:gutter="0"/>'
        '<w:titlePg/>'
        '</w:sectPr>'
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
        f"<w:body>{''.join(blocks)}{sect_pr}</w:body></w:document>"
    )


def write_docx(out_path: Path = OUT_DOCX) -> Path:
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/word/header1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'
        '<Override PartName="/word/footer1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
        '<Override PartName="/word/header2.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.header+xml"/>'
        '<Override PartName="/word/footer2.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>'
        '</Types>'
    )
    root_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="word/document.xml"/>'
        '</Relationships>'
    )
    doc_rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header1.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>'
        '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/header" Target="header2.xml"/>'
        '<Relationship Id="rId4" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer2.xml"/>'
        '</Relationships>'
    )

    os.makedirs(out_path.parent, exist_ok=True)
    with zipfile.ZipFile(out_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", root_rels)
        zf.writestr("word/_rels/document.xml.rels", doc_rels)
        zf.writestr("word/document.xml", build_document_body())
        zf.writestr("word/header1.xml", _header_xml("CYMC301: Blockchains and Cryptocurrencies"))
        zf.writestr("word/footer1.xml", _footer_xml("CYMC301 — Quisquis Implementation"))
        zf.writestr("word/header2.xml", _header_xml(""))
        zf.writestr("word/footer2.xml", _footer_xml(""))
    return out_path


if __name__ == "__main__":
    path = write_docx()
    print(f"Generated {path} ({path.stat().st_size} bytes)")
