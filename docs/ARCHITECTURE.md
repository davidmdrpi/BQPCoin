# BQPCoin architecture: cryptographic minimalism and complexity separation

Status key: **[built]** is implemented in this repository, **[planned]**
is designed but not implemented, **[decision]** needs a choice from the
project owner, **[open]** is an unsolved research problem.

The adversaries referred to below (A: classical P = BQP; B: physical
quantum computer) are defined in [THREAT_MODEL.md](THREAT_MODEL.md).

## 1. Principle: one assumption per layer, never mixed

| Layer | What it protects | Allowed assumptions | Why |
|---|---|---|---|
| **Consensus**: signatures, hashes, PoW, Merkle trees, migration proofs | Ownership of coins and the ledger's history | **One-way functions only** (SHAKE256) | A break here is irreversible: stolen coins stay stolen. Use the weakest assumption that can work. |
| **Transport**: P2P encryption and peer authentication | Privacy of who relays what; resistance to eclipse attacks | Unstructured or long-studied structured problems, always **combined** | Key agreement cannot be built from one-way functions alone (Impagliazzo–Rudich), so some extra assumption is unavoidable. A break here costs privacy, not coins. |

"Zero algebraic trapdoors in consensus" is enforced by the code: every
scheme ID accepted by `Params::allowed_schemes` is SLH-DSA over SHAKE256,
and every consensus digest is `tagged_hash` (SHAKE256-512). The one
256-bit hash is a policy's hashlock, which needs only preimage resistance
(§2b).

BQPCoin also uses **one hash function in consensus**. Your proposal mentioned
BLAKE3-256 alongside SHA-3. I have not adopted BLAKE3 for consensus, for two
reasons. A second hash doubles what has to be audited. And a 256-bit digest
gives only about 85-bit collision resistance against adversary B's BHT
attack, below the 512-bit policy used everywhere else. BLAKE3 could still be
used *inside* the migration STARK if prover speed demands it (§6).

## 2. Consensus signatures: SLH-DSA (FIPS 205), and an LMS hybrid **[built]**

| Scheme ID | Parameter set | Public key | Signature | NIST category | Mainnet |
|---|---|---|---|---|---|
| `0x01` | SLH-DSA-SHAKE-128f | 32 B | 17,088 B | 1 | No (testing) |
| `0x04` | SLH-DSA-SHAKE-128s | 32 B | 7,856 B | 1 | **[decision]** |
| `0x02` | SLH-DSA-SHAKE-192s | 48 B | 16,224 B | 3 | Yes |
| `0x03` | SLH-DSA-SHAKE-256s | 64 B | 29,792 B | 5 | Yes (wallet default) |
| `0x05` | LMS-SHAKE-192 (SP 800-208) + SLH-DSA-SHAKE-192s fallback | 96 B | 901 B one-time, 16,225 B fallback | 3 | Yes (opt-in) |

**[decision] Should 128s be spendable on mainnet?** Your v0.1 table chose it
for its 7.8 KB signatures, which is about 3.8× more transactions per block
than 256s. NIST defines category 1 as "as hard as AES-128 key search",
Grover included, so 128s is within the standard's post-quantum claims.
On the other hand, your own two-adversary model gives adversary B Grover
against the 128-bit preimage problems inside SLH-DSA, and the rest of the
chain is sized at ≥ 170 bits. The code supports either choice: allowing
128s on mainnet is a one-line change in `Params::mainnet()`. The address
commits to the scheme, so outputs locked to 192s/256s are unaffected either
way.

### The stateful hybrid (`0x05`) **[built]**

Stateful hash-based keys give much smaller signatures, but they are
broken by state reuse: a restored backup, a cloned VM or a second device
signing with the same one-time key. So the stateful path is an *opt-in*
scheme ID whose address also commits to a **stateless SLH-DSA fallback
key**, and a signature says which it uses.

* **The stateful key** is LMS (RFC 8554) with NIST SP 800-208's
  SHAKE256/192 parameter set `LMS_SHAKE_M24_H10` / `LMOTS_SHAKE_N24_W8`
  (typecodes 0x15 / 0x10): 1,024 one-time keys (leaves) of 26 Winternitz
  chains each, and a 900-byte signature. Its 192-bit SHAKE256 outputs
  match the fallback's n, so both paths are category 3, the mainnet
  policy. LMS was chosen over SHRINCS-style constructions (smaller,
  ~0.3 KB, but unstandardised and specified at category 1) and over XMSS
  (standardised too, no smaller, more complex).
* **The fallback** is SLH-DSA-SHAKE-192s, stateless.
* **Public key** (96 B): the LMS key (`u32 type ‖ u32 OTS type ‖ I ‖
  root`), then the fallback's. **Signature**: a tag byte (0 one-time, 1
  fallback) and that signature: 901 or 16,225 bytes. LMS has no context
  parameter, so the one-time path signs FIPS 205's pure-mode
  `0 ‖ |ctx| ‖ ctx ‖ msg`, keeping transaction and P2P contexts apart
  as for SLH-DSA. A stateful scheme can't be a P2P identity scheme.
* **Keys** come from the wallet seed by two domain-separated expansions:
  the LMS identifier and seed (private keys derived as in RFC 8554
  Appendix A), and the fallback's seeds. Generating the LMS tree is
  about 6.8 million SHAKE256 calls (a few seconds on every core). Signing
  is deterministic, the randomizer `C` derived from the seed as in the
  reference implementation.
* **Consensus refuses a leaf recorded on the active chain.** A one-time
  signature's leaf
  nullifier, a tagged hash of the LMS public key and the leaf number,
  joins the chain's nullifier set (shared with claimed snapshot entries;
  different tags, so no collision). A leaf already recorded is refused
  (`LeafReused`), and so is one leaf twice in a transaction or a block
  (`DuplicateLeaf`), all before any signature is verified. Two pending
  transactions with one leaf conflict in the pool, first seen. The set is
  persisted (`nullifiers` table, format 4). Rules version 5.
* **What that does and doesn't protect.** While the spend that used a
  leaf is on the active chain, no other signature from that leaf can be
  mined, so a forgery from reused signatures is refused. But consensus
  sees only confirmed spends: a reorg that drops the spend frees the leaf
  again, and two *pending* signatures from one leaf are public before
  either confirms, so a forger could race them. Consensus is a backstop;
  **never signing twice with a leaf is the wallet's job**.
* **The wallet's signing state** (`signing_state`, after NIST SP 800-208
  §9.1). The chain can't tell a wallet which leaves it released: a
  payment it signed and abandoned, or one a reorg removed, still
  released its leaf. So a wallet signs with a leaf only when it can
  establish that its state is the current, live record of its own
  history:
  * **bound to one wallet:** the state records the wallet's ID (a tagged
    hash of its seed) and is created only together with a new wallet,
    from a fresh random seed (`Wallet::generate_with_signing_state`), so
    a key it doesn't list has never signed. A wallet refuses another
    wallet's state;
  * **reserved before signing:** each leaf is written to disk before its
    signature exists (a temporary file, flushed, renamed over the state,
    the directory flushed): a crash can waste a reserved leaf, never hand
    it out twice;
  * **one writer at a time:** reservations run under an exclusive file
    lock and reread both files, so wallet instances (threads or
    processes) sharing one state never get the same leaf;
  * **bound to its live copy:** the lock file records a random token, the
    number of reservations, and the identity of the state file: its
    device, inode and the inode's generation number. File systems reuse a
    freed inode number at once, so the number alone can't tell a restored
    copy from the generation it was taken from; ext4, XFS and Btrfs give a
    reused inode a new generation. (The previous lock recorded only the
    inode, and a backup restored to a new place could be accepted;
    `a_restored_backup_on_a_reused_inode_is_refused` reproduced it on the
    first try.) Each reservation writes a new state file, records its
    identity in the lock file (with the identity of the file it
    replaces), and only then renames it into place. A copy restored from
    a backup no longer matches: in a new place the identities differ, and
    over the live files the lock's record or the count is older;
  * **recovery by identity, keeping the leaf consumed:** a crash
    between recording a reservation and the rename leaves the previous
    file in place, one reservation behind, exactly where the lock says it
    was. So does a hard-link backup (`cp -al`, rsnapshot) of that file put
    back after a reservation that returned and may have signed, and the
    two can't be told apart. That is the only mismatch accepted, and the
    lock records the pending reservation (key and leaf), so recovery
    completes it: the leaf stays consumed, never offered again. A count
    alone is never
    evidence: the previous design accepted a state one reservation
    *ahead* of its lock as a crash, so a backup taken between its two
    writes could roll reservations back (`a_backup_taken_between_the_two_writes_is_refused`).
    Both files are checksummed;
  * **Linux file systems with generations only:** reading the generation
    (`FS_IOC_GETVERSION`) is the code base's one `unsafe` call. The kernel
    writes a 32-bit `int`, read from the start of a `long`-sized buffer in
    native byte order (right on big-endian machines too). On tmpfs, NFS,
    FUSE and vfat the ioctl fails, and on other systems there is none:
    there, signing state can't be created or opened, and stateful keys
    sign with their fallback;
  * **otherwise, the fallback:** without state (any seed-only restore),
    with another wallet's, a restored, moved, missing, corrupt or
    unwritable one, or once all 1,024 leaves are reserved, stateful keys
    sign statelessly. One-time signing resumes only on fresh trees, in a
    new wallet: sweep to it with the fallback.

  What this can't detect is a rollback of a whole file system with its
  inodes, which restores the same identities: a VM snapshot, a disk
  image, or a Btrfs or ZFS snapshot rolled back. Stateful keys must not
  run from snapshots or clones (SP 800-208 §9.1), and should be avoided
  where that can't be ruled out. (Consensus still refuses a leaf already
  on the active chain, but two signatures from one leaf, both seen
  before either confirms, are enough to forge with it.) Back up the
  seed, never the state.

  Tests cover a restart after an abandoned payment and before any
  broadcast, a reorg followed by a restart (consensus frees the leaf,
  the wallet doesn't), a valid older backup restored to a new place,
  over the live files and as the state file alone, another wallet's
  valid state, creation only fresh, four instances reserving at once
  (100 distinct leaves), exhaustion after leaf 1,023, a crash between
  the two writes, and missing, corrupt and unwritable state. Each
  guarantee's test fails without it.
* **Throughput.** A one-input, two-output payment is 16,499 bytes with
  192s, **1,224 bytes** with the hybrid's one-time path and 16,548 with
  its fallback (a test measures them): **13.5× the payments per block**,
  about 22.8 payments/s at 16 MiB per 600 s before block overhead.
* **Implementation** (`src/lms.rs`) is generic over the hash. Tests check
  RFC 8554's Test Case 2 byte for byte (SHA-256: both trees' public keys
  and the leaf-level signature); NIST's ACVP verification vectors for
  SHAKE256/192 (`LMS_SHAKE_M24_H5` / `LMOTS_SHAKE_N24_W1`, an accepted and
  a rejected case); and our parameter set against an independent
  implementation (`hbs-lms`) both ways: its verifier accepts our
  signatures, ours accepts its. The SP 800-208 typecodes were confirmed
  in two independent implementations' tables, and agree with RFC 9858.

Other protections already built: the address commits to the scheme; the
sighash commits to the chain ID, the spent value and the address; the chain
ID commits to the network's name **and its genesis block** (time, target and
message; `BQPCOIN/chain-id/v2`, rules version 7), so a network reset with a
new genesis is a new signing domain even under the same name; signing is
deterministic; witnesses are segregated, so txids are non-malleable; and a
signature cache with parallel verification speeds up validation.

**Verification caches are bounded** (`src/bounded.rs`, `chain::CacheCaps`).
Verified signatures (keyed by scheme, key, message and signature),
verified claim proofs (by context and proof) and headers whose PoW was
checked during sync each live in a two-generation set: new entries go into
the newer generation; when it is full the generations rotate, the older
one is dropped, and its allocation is reused. A hit in the older
generation is promoted, so an entry in use (a transaction waiting in the
mempool, then confirmed) survives rotations while the rest ages out.
Default budgets: 65,536 signatures (several full blocks' inputs, mempool
to block, and a reorg), 4,096 claim proofs (a full block holds a few
dozen), 32,768 PoW-checked headers (more than the pending headers plus the
download window). Memory is bounded at all times, and the PoW set no
longer drops everything at 100,000 entries. An evicted entry is only
verified again, so the budgets bound memory, never correctness
(`NodeConfig::cache_caps`; a budget of 0 disables a cache). A block the
local miner just found is marked PoW-checked, so it isn't evaluated twice.
A PoW-checked header is consumed by its block (removed on use), so the
set holds headers still waiting for their blocks, and abandoned ones age
out. `Chain::signatures_verified()` counts every signature verification
run, passed or failed (a refused block counts the work done on its whole
batch), and `Chain::pow_evaluated()` every block PoW evaluation at
submission; cache hits count in neither.
*Tests:* `tests/caches.rs` (a mempool signature a hit in its block; with a
budget of 2, payments through the mempool, a block, a reorg out and a
reorg back verifying evicted signatures again, ending on the same tip and
UTXO digest as the default budget; a disabled cache verifying 9 times for
3 payments, with the same outcome; branch headers PoW-checked ahead of
their blocks, consumed by them, and with a budget of 2 two of four
evicted and evaluated again; every cache within its budget throughout; a
forged signature counting as one verification, and a block of a valid
then a forged payment as two); `tests/claims.rs` (a claim proof a hit in its block, and
verified again with the claim cache disabled, the block and UTXO set the
same); `src/bounded.rs` unit tests.

## 2b. Spending policies: multisig, timelocks, hashlocks **[built]**

An address can commit to a **policy** instead of a single key
(`src/policy.rs`). There is no script interpreter: a policy is a set of
alternative **clauses**, committed as a SHAKE256 Merkle tree (MAST), and
each clause is a **flat conjunction** of conditions. All the ORs are the
tree's leaves; nothing inside a leaf branches.

| Condition | Holds when |
|---|---|
| `Keys { k, keys }` | k of the n listed keys (n ≤ 16) sign, with any allowed scheme, the LMS hybrid included. The listed keys share no signing key: a hybrid's LMS key or fallback can't appear again in the same condition, alone or in another hybrid, so one signer never fills two slots |
| `AfterHeight(h)` | the spending block's height is at least h |
| `AfterTime(t)` | the spending block's median-time-past is at least t |
| `OlderBlocks(n)` | at least n blocks since the spent output's block |
| `HashLock(h)` | a 32-byte preimage with SHAKE256-256 equal to h is revealed |

* **Commitments.** A clause's leaf is `H("policy-leaf", encoding)`;
  interior nodes are `H("policy-node", left ‖ right)`, an odd node carried
  up unchanged so every leaf has one path; the address is
  `H("policy-address", root)`, tagged apart from key addresses. A spend
  reveals only its clause and path, so unused branches stay private.
* **Timelocks need no transaction fields.** They are checked against the
  spending block and the spent UTXO's stored height. Absolute times use
  the median-time-past of the 11 blocks before the spending block (as in
  BIP 113), which its miner can't move forward, and which the mempool
  evaluates exactly for the next block. A reorg can take a timelock back
  out of reach (a lower height, or the spent output re-mined later), so
  the mempool revalidates its transactions' inputs after every chain
  change and drops those the next block could no longer include. That
  check covers only what the chain's state decides (inputs, maturity,
  nullifiers, timelocks), not signatures or claim proofs, which don't
  change. The pool takes only spends of confirmed outputs, so there are
  no pooled descendants to evict with a parent.
* **Relative age inside a block.** An output spent in the block that
  creates it has age 0: `OlderBlocks(0)` holds there and `OlderBlocks(1)`
  doesn't. Outputs enter the UTXO set at their block's height as each
  transaction is applied, and the pool refuses a child until its parent is
  mined.
* **Hashlocks are 256-bit.** A hashlock needs preimage resistance, not
  collision resistance: whoever picks h knows a preimage already, and a
  second preimage of their own choosing gains them nothing. Finding a
  preimage of a SHAKE256-256 digest costs about 2^256 classically and
  about 2^128 sequential Grover iterations, like recovering a 256-bit
  ChaCha20 key (§5) or an AES-256 key (NIST's category 5 benchmark). The
  32-byte digest keeps HTLC witnesses small. Policy *addresses* stay
  512-bit, because there collisions matter: a participant helping build a
  policy must not be able to find two policies with one address, which a
  256-bit digest would allow at about 2^85 under BHT.
* **Every clause needs a key condition.** A hashlock alone could be
  spent by whoever first sees the preimage, a relay or a miner; requiring
  a signature closes that. Policies with a keyless clause can't be built,
  and consensus refuses one revealed anyway.
* **Signatures are bound to their clause.** Signers sign
  `H("policy-sighash", sighash ‖ leaf)`, so a signature can't be moved to
  another branch with the same keys.
* **Witness.** A policy spend's witness is the clause, its path, and per
  condition its satisfaction: exactly k (index, signature) pairs with
  strictly increasing indices for a key condition, the preimage for a
  hashlock, nothing for a timelock. It is marked by `0xFF` where a key
  witness has its scheme byte, so key-spend encodings are unchanged.
* **Consensus** (rules version 6) checks, before any signature: the
  clause is in the committed tree (`AddressMismatch`), well formed with
  well-formed satisfactions (`MalformedPolicy`), every timelock reached
  (`TimelockNotReached`), every preimage right (`BadPreimage`), and every
  key's scheme allowed. Each signature is then verified like any other,
  and an LMS one-time signature's leaf is recorded and checked
  (`LeafReused`, `DuplicateLeaf`) exactly as for a single-key spend.
* **Limits:** at most 16 conditions per clause, 16 keys per key
  condition, 2^16 clauses (a path of at most 16). Validation and the wire
  decoder share these bounds, so a block valid locally is one every peer
  can decode.

What it covers: k-of-n multisig, vaults with timelocked recovery keys,
escrow, and hashed timelock contracts (HTLCs) for atomic swaps with any
chain that can verify a SHAKE256-256 preimage.

**Wallet support** (`src/descriptor.rs`, `src/partial.rs`, `src/wallet.rs`):

* **Descriptors** are a policy's canonical text form, for sharing it
  between co-signers and backing it up:
  `policy(and(keys(2,[1a2b3c4d/7]192s:<hex>,...)),and(keys(1,...),older(1008)))#<checksum>`.
  Clauses are `and(...)` of `keys(k,...)`, `after(h)`, `after_time(t)`,
  `older(n)` and `hashlock(<hex>)`, in tree order, so the text fixes the
  address. A key may carry its **origin**, the deriving wallet's 4-byte
  fingerprint and the key's index. A 4-byte checksum (a tagged SHAKE256
  hash) catches typos and truncation, and only one spelling is accepted
  (lower-case hex, no spaces or leading zeros), so a descriptor
  round-trips exactly.
* **Import and restore.** Wallet keys derive from the seed and an index
  alone, so a wallet importing a descriptor derives the keys whose origin
  names its fingerprint and checks they match (`KeyMismatch` otherwise),
  and new keys come after every imported index. A policy with none of the
  wallet's keys is tracked watch-only.
* **Backups.** The seed and the descriptors restore every policy key.
  They don't restore hashlock secrets: a descriptor holds only the hash,
  and the seed doesn't derive them. Back up the preimages the wallet
  knows (`Wallet::preimages`) separately and securely; a restored wallet
  without them can't use a branch that needs one.
* **Tracking.** For each output of a tracked policy, and each clause, the
  wallet reports the signatures it can't make, the preimages it doesn't
  know, and the first height and median-time-past its timelocks (and a
  coinbase's maturity) allow. Its policy balance splits into *spendable*
  (some clause it can satisfy alone at the next block), *locked* (alone,
  but timelocked) and *needs others*. Ordinary payments don't touch policy
  outputs; `sweep_policy` spends one alone with the ready clause needing
  the fewest signatures.
* **Co-signing.** A `PartialTx` carries the chain, the transaction, and
  per input the spent output, clause and path, so a co-signer needs
  nothing else to check and sign it, and every co-signer signs the same
  clause. A partial consensus would refuse for its amounts or inputs (a
  repeated input, outputs worth more than the inputs, inputs over
  `MAX_MONEY`, or a total that overflows, all with checked arithmetic) is
  refused when it's made, locally or from the wire, before anyone signs
  (or spends a one-time leaf) for it. All of that is fixed when it's made and can't be edited after,
  so no signature outlives its message. Each signature and preimage is
  verified as it's added, from a wallet, another copy (`combine`, for
  parallel signing) or the wire, so `finalize` only picks each
  condition's first k signatures. A wallet signs only inputs spending a
  policy it tracks, each the chain's unspent output it names, on its own
  chain, and stops at each condition's threshold, so no one-time leaf
  goes on a signature that wouldn't be used. Signing never reveals a
  preimage: `release_preimages` adds the wallet's for one input of a
  tracked policy, explicitly, because a secret in a partial transaction
  travels with it whether or not it's broadcast (in a swap, release it
  only when the spend should happen). An abandoned partial keeps the
  leaves it was signed with; a replacement signs with the next ones. Stateful keys sign with a reserved leaf when the
  wallet has signing state, else with their fallback, as for payments.

*Tests* (`tests/policy.rs`): every clause's path reaches the root and no
other clause's does; malformed policies are refused; witnesses round-trip
and key witnesses encode as before; 2-of-3 multisig with every malformed
satisfaction and a wrong signer; signatures bound to their clause; a
clause outside the tree, and a keyless one, refused; absolute height and
time locks in the pool and in a block; a relative lock counted from the
output's block; an HTLC claimed with the preimage and refunded only after
its height, the preimage alone useless; LMS keys in a policy keeping
their leaf rules; disallowed schemes; a reorg that moves the spent
output later, evicting the pooled spend; keys sharing a signing key
refused, in a policy and by consensus even with every signature valid;
paths of depth 16 and 17 treated alike by validation and decoding; and
relative locks for an output spent in its own block. `tests/wallet_policy.rs`
covers the wallet: descriptors round-tripping exactly and malformed ones
refused; a restored wallet recognising its keys from their origins, and a
wrong origin refused; each clause's status through a vault's timelock and
a preimage; coinbase maturity; a 2-of-3 signed serially off the wire and
in parallel; partial transactions refusing bad signatures, preimages,
paths, other spends, other chains and spent or misstated inputs; signing
never revealing a preimage, and an unrelated partial getting no signature
or secret; preimages restored from their own backup; and stateful keys in
policies signing with one-time leaves, a replacement for an abandoned
partial with the next leaf; and repeated inputs, overspending outputs
(also edited on the wire), overflowing totals and inputs over `MAX_MONEY`
refused before anyone signs, so no leaf is reserved. Each guarantee's
test fails without it (checked by mutation). Each rule's test fails without
it (checked by mutation).

## 2c. Wallet interface: RPC, wallet file, command line **[built]**

A node with `--datadir` serves a **JSON-RPC** interface (`src/rpc.rs`) and
keeps a **wallet** in its data directory. The command line's wallet
subcommands (`wallet`, `send`, `descriptor`, `partial`, `claim`, `rpc`)
are clients of it.

* **Transport and access.** JSON-RPC 1.0-style requests (positional
  params) over HTTP/1.1 `POST`, on **loopback addresses only** (default
  port: the node's own P2P port + 1, so nodes given distinct `--listen`
  ports get distinct RPC ports; an ephemeral P2P port, or 65535, gets an
  ephemeral RPC port). Only the port follows `--listen`: the RPC host is
  always `127.0.0.1`, so a node listening for peers on `0.0.0.0` still
  serves its RPC on loopback. The node records the address in
  `<datadir>/rpc.addr` while it runs (overwritten at each start, so one
  left by a killed node is replaced), and the client, given `--datadir`,
  finds it there (`--rpc` overrides). A missing, unreadable or malformed
  record is an error, never a fallback to a default port, where another
  node could receive the cookie. Before any command, the client asks the
  node for its network (`getinfo`) and refuses one other than the
  network it was given (`--network`, regtest by default), so a mainnet
  data directory used without `--network main` reaches no wallet. It also
  compares the chain ID, which commits to the genesis: after a reset (a
  new genesis under the same name), an old node's wallet can't be asked
  to sign on the old chain. Each
  request is authenticated with HTTP Basic
  against a random cookie the node writes owner-only to
  `<datadir>/rpc.cookie` at start and removes at shutdown, compared in
  constant time; whoever can read the data directory can drive the node.
  A request's head is read within a 16 KiB budget (each line bounded),
  and its body (at most 64 MiB, for hex claim proofs and partial
  transactions) only after authentication; at most 16 connections at
  once. The **client** (`rpc::call`, so the CLI and any library caller)
  refuses a non-loopback address before connecting: the cookie and
  requests (passphrases, seeds) travel as plain HTTP, never off the
  machine.
* **The wallet file** (`src/wallet_file.rs`, `<datadir>/wallet.dat`):
  * a **public section** in the clear: scheme, wallet ID and fingerprint,
    derived public keys, tracked descriptors, the hashes of known
    preimages. A **locked** wallet keeps only this, which is enough to
    track every output and report balances and policy coins;
  * a **secret section**: the seed and the preimages, sealed with
    ChaCha20-Poly1305 under a key derived from the passphrase by
    **Argon2id** (64 MiB, 3 passes, a random salt), with a fresh random
    nonce at every write. The associated data binds it to the wallet's ID
    and KDF parameters, so it opens under its own public section only.
    A wrong passphrase or any change fails authentication;
  * a checksum over the whole file, and on unlock every stored public key
    is derived from the seed again and must match (`KeyMismatch`), so a
    forged public section can't make the wallet sign for a key that
    isn't its own;
  * written atomically (a temporary file, flushed, renamed over),
    owner-only.
* **Locking.** `walletpassphrase` unlocks for a number of seconds, then the
  node locks the wallet again by itself (seed, key pairs, preimages and
  the sealing key dropped and zeroed). The passphrase is checked every
  time, so a wrong one can't extend an unlocked session either. While locked, anything needing the
  seed (new keys, signing, preimages, the seed itself) returns
  `WalletLocked`, and so does handing out a key: even one discovery has
  already derived is issued only by an unlocked wallet; a descriptor whose keys the wallet already has imports
  and saves while locked.
* **Stateful wallets.** `createwallet` with the `hybrid` scheme creates the
  wallet's one-time signing state (`<datadir>/wallet.signing-state`) with
  it, the only way state is ever created (§2); the node reattaches it at
  start if it is live and the wallet's own. A restored wallet has none
  and signs with its fallback. The passphrase is checked before any state
  is made; if the wallet file then can't be written, the state this call
  made is removed (its seed is gone with the failed wallet, so no key of
  it ever signed), so a retry works; so are the files of a state whose
  own creation fails partway (the lock it had made, a half-written
  state), removed by the constructor, which knows they are its own.
  State already there, or a stray lock file, is never touched: creation
  refuses until it is moved aside.
* **New wallets** default to SLH-DSA-SHAKE-256s (category 5) on mainnet,
  and 128f on regtest; a scheme the network doesn't allow is refused.
* **Restoring from the seed.** The seed doesn't say how many addresses were
  handed out, so `restorewallet` derives receiving keys until 20 in a row
  hold no unspent output, and further with its `keys` parameter (for
  wallets that handed out more than 20 unfunded addresses in a row; more
  than 100,000 is refused, not capped). A restore on a node that hasn't
  synced sees few funds, so discovery is **repeatable**: `rescanwallet`
  continues from what the chain now shows, deriving only keys the wallet
  lacks. It needs the wallet unlocked only when it must derive a new key
  (`WalletLocked` otherwise); checking keys it already has works locked,
  and issues none of them. Discovery checks addresses
  against one snapshot of the chain's funded addresses, so the node's
  lock is held for one pass over the UTXO set, not while keys derive.
  The keys discovery derives to *look* are not *issued*: the wallet keeps
  a separate, persisted issuance cursor, moved past keys handed out
  (`getnewaddress`, `newpolicykey`, imported origins) and keys found
  funded, never past the lookahead. A wallet restored with nothing to
  find hands out index 1 next, not 20, so its first payment lands inside
  the gap the next default restore or rescan scans.
  Policy keys come back with their descriptors (§2b).
* **Payments in a row.** `send` never selects an output a pooled
  transaction already spends, and holds the wallet through submission, so
  a second payment before the first confirms uses other coins instead of
  signing a conflict (which, for a stateful wallet, would spend a
  one-time leaf for nothing).
* **Signing without the chain.** `send`, `sweeppolicy` and
  `partialsign` hold the node's chain lock only to draft: select the
  coins (or check a partial's inputs against the chain), lay the
  transaction out and copy what signing needs (`ChainSnapshot`, bound to
  the wallet that took it: the chain ID, the block template budget, and,
  for each stateful key the signing may use, which of the leaves it could
  take next the chain records). The signing state itself is read once,
  before the chain lock (its read waits for the state's file lock), for
  every key's next leaf; the snapshot under the lock only looks up the
  chain. Without signing state no leaf is read and stateful keys sign
  with their fallback; with it, a key reads from its next leaf until it
  has as many unrecorded leaves as it could use, usually one lookup per
  signature, instead of its whole tree (0.46 ms per hybrid key). A leaf outside what was read, as when another
  instance reserved meanwhile, is never signed with: it stays consumed
  and the signature falls back. The drafts are crate-private and carry
  the partial transaction they checked, so the transaction signed is the
  one checked, by the wallet that checked it: the same seed, and for a
  payment each input's key the one the wallet would sign with (a wallet
  restored from the seed under another scheme refuses it). The signatures, slow with
  hash-based keys, are then made with the chain free, so blocks arrive
  and the miner works meanwhile; the wallet stays held throughout, so
  payments are still made one at a time. Admission checks the result
  against the chain as it is then: an input spent while signing (a block,
  or a conflict from elsewhere) is refused, and any one-time leaf it used
  stays consumed. Measured on regtest (128f keys), the longest wait for
  the chain lock during a 40-input `send` fell from 2.16 s, the whole
  signing, to 52 ms, mostly admission verifying the 40 signatures.
* **Methods.** Node: `getinfo`, `getblockcount`, `gettxoutsetinfo`, `stop` (a clean shutdown), `sendrawtransaction`, `getrawmempool`,
  `generatetoaddress` (regtest only), `setmining` (pause or resume the
  node's own `--mine-to` miner, optionally for exactly N more of its own
  blocks; refused on a node without one). Its controls share one lock
  with the miner's last check, submission and budget count, so once
  `setmining` returns, no block found before it is submitted or counted:
  a paused node's height stays put. The node can also start paused
  (`--mine-paused`). `getinfo` also reports
  the tip's and the next block's PoW targets and whether mining is
  paused. Wallet: `createwallet` (returns the
  seed once, to back up), `restorewallet` (seed, passphrase, scheme,
  `keys`), `walletpassphrase`, `walletlock`, `getwalletinfo`,
  `getnewaddress`, `getbalance`, `listunspent`, `send`, `dumpseed`, `rescanwallet`. Claims: `claimstatus`. Policies: `newpolicykey`,
  `importdescriptor`, `listdescriptors`, `listpolicycoins`, `addpreimage`,
  `dumppreimages`, `sweeppolicy`. Co-signing: `partialcreate`,
  `partialsign`, `partialrelease` (the explicit preimage release, §2b),
  `partialcombine`, `partialdecode`, `partialfinalize`. Amounts are
  integers in base units; transactions and partial transactions travel
  as hex.
* **Amounts on the command line say their unit** (`src/amount.rs`): a
  decimal or a number with `bqp` is coins (`1.5`, `2.0`, `2bqp`), a whole
  number with `base` is base units (`2000base`), and `0` is either. Units
  are case-insensitive, leading zeros are allowed, `.5` is half a coin but
  `2.` is refused, and nothing above `MAX_MONEY` is accepted. A bare
  whole number such as `2` is refused as ambiguous, with both spellings in
  the error, for `send`'s amount and every `--fee`: neither `send ADDR 2`
  (2 base units, or 2 BQP?) nor `--fee 2000` can be misread 10^8 times
  over. Every command also refuses an argument it doesn't take (before
  anything is sent), so a unit typed apart from its number
  (`send ADDR 1.0 base`, `--fee 1.0 base`) is an error, not ignored.
  JSON-RPC parameters stay base-unit integers.
* **Options are checked per command, before anything connects.** A
  command family parses all its members' options, so each subcommand
  refuses the ones it doesn't take (`wallet create --seed-file F` would
  otherwise create a fresh wallet and ignore the seed), and any option
  given twice is an error, since the second value would silently replace
  the first. The node's own options and the standalone commands (`demo`,
  `keygen`, `params`, `pow-bench`, `pow-quantum`) follow the same rule;
  the node's `--connect` and `--seed` stay repeatable.
* **Payments are sized to a block before they are signed** (local policy,
  not consensus: no rules-version change). `miner::template_budget`, the
  block limit less the miner's 4 KiB header-and-coinbase reserve
  (16,773,120 bytes on mainnet), is shared by the miner, the wallet and
  the mempool:
  * the wallet counts the payment's size without building any signature
    (`Transaction::serialized_size_with`: the unsigned transaction plus
    each signature's length and length prefix), first with every
    signature at its scheme's longest, a hybrid input at its fallback
    (16,225 bytes). If that bound fits, it signs as usual. If not, and
    the payment spends hybrid inputs whose signing state is attached, it
    plans one-time leaves for the whole payment under a single hold of
    the signing-state lock (`SigningState::reserve_plan`): each key's
    first inputs, as many as it has leaves left, are counted at the
    one-time length (901 bytes) and the rest at their fallback, and the
    leaves are reserved, one durable write per key, only if the payment
    then fits. Each planned input signs with its leaf, and only the
    inputs sized at their fallback use it, so the size can't grow after
    the check (a leaf that can't be used is `WalletError::SigningState`).
    Otherwise the payment is refused before signing, saying how many
    inputs it needed and to consolidate first, and no leaf is reserved.
    A restored wallet without signing state gets the fallback bound. A
    two-input payment is 2,294 bytes with two one-time signatures and
    17,618 with one and a fallback; on mainnet, 1,024 hybrid inputs fit
    with a single leaf left (832 bytes to spare) but not with none. The
    signed size is checked exactly too. On
    mainnet a two-output payment fits 560 256s inputs (16,760,396 bytes)
    but not 561, or 1,026 192s inputs but not 1,027;
  * a policy spend's bound (`PartialTx::max_final_size`) counts, per key
    condition, the k longest of its signatures: those present at their
    length, the rest at their scheme's longest. It is checked when the
    spend starts and before this wallet signs one received from others;
    `partialfinalize` checks the exact size;
  * the mempool refuses a transaction larger than the budget
    (`MempoolError::TooLargeForBlock`), including one in a saved pool
    loaded again, so nothing accepted locally is too large ever to be
    mined.
* **Balances by what the next block can spend.** `getbalance` and
  `wallet balance` stay the confirmed total. `getwalletinfo` adds
  `balances` (`wallet balances`): `spendable` (mature, not already spent
  by a pending payment), `immature` (coinbases not yet mature for the next
  block), `reserved` (mature, spent by a pending payment), summing to
  `confirmed`. With testnet's maturity of 100, a wallet that mined blocks
  1-10 shows 0 spendable and 500 immature at tip 99, and 50 spendable at
  tip 100. `listunspent` marks the coins a pending payment already spends
  (`reserved`), which `send` won't select.
* **Secrets never on the command line.** Arguments are kept by shell
  history and shown in the process list, so the CLI reads a restored seed
  (`wallet restore`), a claim's Bitcoin key and a hashlock preimage
  (`descriptor preimage`) from a file option (`--seed-file`, `--key-file`,
  `--preimage-file`) or standard input, and refuses them as arguments;
  passphrases come from `BQPCOIN_PASSPHRASE` or standard input. The raw
  `rpc` command reads a parameter given as `-` from standard input, and
  requires it for the secret parameters of `createwallet`,
  `restorewallet`, `walletpassphrase` and `addpreimage`.
* **Claims** (`src/claim_tool.rs`, `bqpcoin claim`): the snapshot's entries
  as a file (`BQPSNAP1`), a Bitcoin private key as WIF or hex. The tool
  finds every entry the key determines in each format (compressed and
  uncompressed P2PKH, P2WPKH, P2SH-P2WPKH, from `outputs_of_key`), checks
  the file's root against the node's (`getinfo`), proves one claim per
  entry (seconds each) paying its value less a fee to a BQPCoin address,
  and submits them (`sendrawtransaction`), or prints them with
  `--dry-run`. The snapshot file's root is checked against the node's
  first, before any entry is skipped or proved. Outpoints are shown and
  selected (`--outpoint`, any case) with the txid as Bitcoin prints it,
  in reversed byte order; the snapshot stores the internal order. Each
  entry is handled on its own, so an interrupted run can
  simply be repeated: entries already claimed on chain or pending in the
  pool (`claimstatus`, by nullifier) are reported and skipped before any
  proving, as is an entry worth no more than the fee, and a failure on
  one entry doesn't stop the rest. `--outpoint` selects entries. On regtest, `node --snapshot FILE` sets the snapshot root
  from a file, for testing claims end to end.

What it doesn't do yet: the key derivation is fixed per wallet file;
changing the passphrase means a new file. (The mempool now persists
across restarts, and the seed plumbing exists: §5b.)

*Tests:* `tests/wallet_file.rs` (round trip, locked wallets refusing
everything secret, wrong passphrases, no secret in the clear, owner-only
permissions, tampered sections, a secret section moved under another
wallet, saving locked and unlocked, unlock checking the seed against the
stored keys); `tests/rpc.rs` (the cookie, JSON-RPC errors, loopback only
for the server and the client, an unauthenticated request answered
without reading its body, the wallet's create/lock/unlock/relock/restart
cycle with a wrong passphrase unable to renew it, two payments before
either confirms, the mainnet default scheme, a restore finding a later
address's funds and spending them (and `keys` past the gap), a restore
before sync completed by a rescan after it, a restored wallet's next
address (index 1, also after a reopen) found by a later default restore
and rescan, a failed stateful creation retried with existing state and
a stray lock left alone, and three nodes co-signing a 2-of-3 over the
RPC); `tests/stateful.rs` adds a state creation failing partway and
leaving nothing behind; `tests/claim_tool.rs`
(the Bitcoin wiki's WIF vectors, snapshot files, a key's entries in every
format, claims built for the right snapshot and accepted); `tests/cli.rs`
(the binary: a node with its RPC and a regtest snapshot, driven by the
wallet, send, rpc and claim subcommands: secrets on standard input and
refused as arguments (the claim key, a preimage, raw RPC parameters), a
wrong snapshot refused before anything is skipped, a claim of one
output selected by its txid as Bitcoin prints it (upper case), then a
rerun claiming the other three
while skipping the claimed one and one below the fee, and a second node
restoring the wallet from a seed on standard input to the same balance). Each
guarantee's test fails without it (checked by mutation).

## 3. Throughput and signature aggregation **[open: aggregation measured, not viable as designed]**

| Scheme | ≈ 1-in/2-out tx | Per 16 MiB block | At 600 s spacing |
|---|---|---|---|
| 256s | 30.1 KB | ~550 | ~0.9 tx/s |
| 192s | 16.5 KB | ~1,000 | ~1.7 tx/s |
| 128s | 8.1 KB | ~2,050 | ~3.4 tx/s |

The structural fix is a **block-wide STARK proving that every SLH-DSA
signature in the block verifies**, so blocks can drop the witnesses. The
trade-offs:

* Prover latency on the miner's critical path.
* A STARK proof's soundness becomes a consensus assumption. It is still
  hash-only, but it is a much larger and more complex piece of code than
  FIPS 205.
* Witness data still has to be available somewhere for at least the reorg
  window.

### Feasibility study (`src/sigagg/`, not consensus) **[measured]**

**What a verification costs.** `sigagg::slh` is a reference
SLH-DSA-SHAKE verifier written from the FIPS 205 algorithms (pure mode
with a context string) that records every hash call. Tests check that it
agrees with the `slh-dsa` crate on every parameter set, valid and
tampered. Its transcripts give the exact work, in Keccak-f permutations,
for a 64-byte sighash under the transaction context. The chain steps
depend on the message's digits; everything else is fixed:

| Parameter set | Permutations, 8 signatures (min / median / max; the median is the mean of the middle two) | Of which WOTS+ chain steps |
|---|---|---|
| SLH-DSA-SHAKE-128s | 2,129 / 2,189 / 2,279 | ~87% |
| SLH-DSA-SHAKE-192s | 3,004 / 3,049 / 3,154 | ~87% |
| SLH-DSA-SHAKE-256s | 4,318 / 4,483 / 4,783 | ~89% |
| SLH-DSA-SHAKE-128f | 6,083 / 6,240.5 / 6,398 | ~94% |

Every F and H call is one permutation. The compressions (T_len, T_k)
absorb several blocks, and so does the message digest for n > 16: its
input is `3n + 87` bytes, which crosses SHAKE256's 136-byte rate.

**The chains as an AIR.** `sigagg::wots_chain` proves a list of WOTS+
chains on Plonky3's Keccak-f AIR (`p3-keccak-air`, 2,633 columns, 24 rows
per permutation).
* For n ∈ {16, 24, 32} a step's input `PK.seed ‖ ADRS ‖ x` fits one
  SHAKE256 block in whole lanes. So the seed, the padding, the start and
  end values, the step-to-step link and the hash-address increment are
  all **linear constraints on the AIR's own limbs**, with no extra
  columns, selected by periodic columns the verifier derives from the
  public chain list.
* **The whole statement is in the transcript** (PR #12 review). The seed
  and the chain list reach the constraints only as AIR constants and
  periodic columns, which the verifier evaluates *after* sampling the
  out-of-domain point. Without binding them first, whoever chose the
  statement after seeing a proof could make coordinated edits whose
  contributions cancel at that point. The transcript therefore starts
  from a tagged digest of a canonical encoding of n, the seed, the chain
  count and every ordered (address, start, steps, end). A test checks
  this on the transcript itself (the first challenge), apart from any
  constraint, for every field and for coordinated edits that keep the
  trace height, and fails if the digest is left out.
* Tests isolate each constraint group by rebuilding a fully consistent
  Keccak trace from edited inputs, and each fails without its group.
* The proof configuration (`sigagg::config`) uses the claims' commitments
  and transcript, without zero knowledge: signatures are public. Its
  profiles' query counts are the fewest that reach 128 bits by Plonky3's
  full conjectured estimate for this AIR (with the random-words
  correction): 114 at rate 1/2, 57 at 1/4, 29 at 1/16. A test checks
  each, and that one query fewer falls short.

**Measurements** (4-core container, `--features parallel`, all 1,845
chain steps of one 128s signature, 2^16 rows):

| Profile | Prove | Verify | Proof | Statement (public data) |
|---|---|---|---|---|
| rate 1/2, 114 queries | 6.9 s (268 permutations/s) | 56 ms | 2.98 MB | 16.0 KB |
| rate 1/4, 57 queries | 10.8 s (170 permutations/s) | 56 ms | 1.63 MB | 16.0 KB |
| rate 1/16, 29 queries | needs a ~22 GB extension: not run | | | |

* The chain wiring costs almost nothing over the bare Keccak AIR; padding
  to a power of two accounts for most of the gap.
* At rate 1/4 the proof is **1.55 MB for 120 steps, 1.58 MB for 478 and
  1.63 MB for 1,845**: nearly flat, as STARK proofs are.
* **The prototype replaces no signature bytes.** Its statement holds
  every chain's start value, and those *are* the signature's WOTS+
  elements: 16 KB of public data for one 128s signature's chains, twice
  the 7.9 KB signature. Dropping signatures needs a **complete circuit**:
  FORS, the hypertree and the digest proven too, with only the public
  key and the sighash public (which the block holds anyway).

**Break-even, an optimistic projection for such a complete circuit.** If
its proof stays at the measured ~1.6 MB (the complete circuit is wider
and taller, so this is a lower bound) and its public data is only what
the block already holds, one proof replaces signatures once it covers
about 1.6 MB of them:

| Scheme | Signature | Signatures to break even | Permutations (median) | Trace (2,633 columns × 8 B) |
|---|---|---|---|---|
| 128s | 7,856 B | ~205 | ~450,000 | 2^24 rows: ~353 GB, ×4 extended |
| 192s | 16,224 B | ~100 | ~305,000 | 2^23 rows: ~177 GB, ×4 extended |
| 256s | 29,792 B | ~55 | ~247,000 | 2^23 rows: ~177 GB, ×4 extended |

Each proven permutation costs about 0.5 MB of trace (24 rows × 2,633
columns) before the blowup. **Merely breaking even needs hundreds of GB of
prover memory**, and a meaningful saving needs a multiple of that. On
this container the time would be about 45 minutes per break-even batch;
a large machine would make the time tolerable, but not the memory.

**Recursion doesn't rescue it.** Splitting a block into per-signature
proofs and aggregating those recursively would require verifying each
proof inside another. With hash-only commitments, that verification is
itself Merkle and FRI hashing: tens of thousands of Keccak-f permutations
per proof, more than the signatures it replaces. Recursion is cheap only
with algebraic hashes (Poseidon and similar), which §1 rules out.

**Verdict.** A block-wide STARK over SLH-DSA verification is **not
viable on commodity hardware** with a uni-STARK Keccak arithmetization:
the break-even batch alone needs hundreds of GB of prover memory. It would
take a much narrower Keccak arithmetization (lookup-based, across
separate tables) *and* large-memory or GPU provers to change that, and
even then the first trade-off above (prover latency on the miner's
critical path) remains. Throughput is better pursued through signature
size:
* allowing 128s on mainnet (§2, **[decision]**): 7.9 KB instead of
  16.2 KB per input, about 2× the transactions per block;
* the opt-in stateful hybrid with an SLH-DSA fallback key in the same
  address (§2, **[built]**): 901-byte signatures instead of 16.2 KB, so a
  one-input, two-output payment of 1,224 bytes instead of 16,499, about
  13.5× the payments per block.

The prototype stays in the tree as measured evidence and as the starting
point if the hardware or arithmetization picture changes. It is not used
by consensus.

## 4. Proof-of-work: SeqMem-SHAKE **[built]**

Implemented in `src/pow.rs`, with parameters in `Params::pow`.

```
seed   = H("pow/seed", header)
mem[0] = H("pow/fill", seed)
mem[i] = H("pow/fill", mem[i-1] ‖ mem[idx(mem[i-1]) mod i])       i = 1 … M-1
s      = mem[M-1]
R times:  j = idx(s) mod M;  s = H("pow/mix", s ‖ mem[j]);  mem[j] = s
pow    = H("pow/final", seed ‖ s)          valid iff leading 128 bits ≤ target
```

Mainnet: M = 2^17 blocks (8 MiB), R = 2^17. That is 262,146 chained
SHAKE256 calls per evaluation, measured at **~176 ms on one x86 core**
(`bqpcoin pow-bench`).

### Why this shape

* **Adversary A gets nothing.** Search over an unstructured function needs
  Ω(N) evaluations classically, with no conditions attached. P = BQP does
  not change this. (Your proposal argued this from simulation overhead,
  "(√N)^c ≥ N". The sturdier argument is that the classical lower bound is
  unconditional, and P = BQP says nothing about exponential-time search.)
* **Adversary B's Grover advantage is limited by depth and memory.** Grover
  needs √N oracle calls run *in sequence* inside one coherent computation.
  Every oracle call here is:
  1. **Sequentially deep:** S = M + R chained hashes. The circuit can't be
     shortened by parallelism, because each hash depends on the last.
  2. **Memory-hard with data-dependent addresses:** each step reads, and in
     the mixing phase writes, an address that depends on the current state.
     Doing that in superposition needs a QRAM over the full M × 512-bit
     scratchpad, used S times per oracle call.

### Grover cost model **[estimated]**

`src/pow_quantum.rs` models a quantum miner from published resource
estimates, and `bqpcoin pow-quantum` prints it. Every input is an explicit
assumption with its source, so the estimate can be re-run as figures
improve.

**The oracle.** One evaluation runs all `M + R` calls reversibly, then
undoes them:
* **Two Keccak-f per call.** A fill or mix call absorbs a tag prefix
  (about 20 bytes) and two 64-byte blocks, 148 bytes, more than
  SHAKE256's 136-byte rate. So an evaluation is **524,291 sequential
  permutations** on mainnet (counted exactly by
  `keccak_calls_per_evaluation`), twice what one permutation per call
  would suggest.
* **Keccak-f cost:** T-depth 432 and T-count 5.07×10^5 per permutation,
  derived from Amy, Di Matteo, Gheorghiu, Mosca, Parent and Schanck,
  *Estimating the cost of generic quantum pre-image attacks on SHA-2 and
  SHA-3* (SAC 2016, arXiv:1603.09383): their SHA3-256 Grover circuit's
  totals (T-depth 2.31×10^41, T-count 2.71×10^44) over ⌊π/4·2^128⌋
  iterations of one permutation and its inverse. 432 is 24 rounds × 18.
* **Memory is quantum data.** Addresses depend on the state, and the mix
  phase writes back, so the scratchpad depends on the superposed nonce. A
  read-only lookup table (QROM, 4L − 4 T gates over L classical words;
  Babbush et al., arXiv:1805.03662) does not apply: each access is a
  controlled-swap network over all M blocks of 512 qubits, gates
  proportional to M · 512 per access, depth proportional to log M. This
  is the "active QRAM" Jaques and Rattew (*QRAM: a survey and critique*,
  Quantum 9, 1922, 2025) argue gives no advantage over classical hardware
  of the same size. A controlled swap is counted as 4 T, an optimistic
  floor.
* **Width.** The scratchpad (M · 512) plus every block the mix phase
  overwrites, kept for reversibility (R · 512): **1.34×10^8 logical
  qubits** on mainnet.

**Hardware.** *Projected:* Gidney and Ekerå's assumptions (*How to factor
2048 bit RSA integers in 8 hours using 20 million noisy qubits*, 2019): a
1 µs surface-code cycle and 10 µs reaction time, so 10 µs per layer of
dependent T gates; about 1,500 physical qubits per logical. *Optimistic:*
100× faster T layers (100 ns), a minimal swap tree, about 600 physical
per logical.

**What drives what.** Timing comes from the oracle's T-depth, which the
Keccak-f permutations dominate: removing all memory-access depth shortens
an optimistic iteration by under 2% (46.19 s to 45.30 s). The access
network instead sets the T-count (gate supply) and the width (qubits),
which the model reports but does not feed back into timing.

**How it is compared.** One quantum machine and one CPU core over the same
**fixed window** (one 600 s target interval), at launch difficulty
(1 nonce in 4,096), the quantum machine **measuring once**: its chance of
a block is sin²((2I + 1)·asin √p) after I iterations (Boyer, Brassard,
Høyer and Tapp, arXiv:quant-ph/9605034; it overshoots past the optimum, so
the model also reports the best stopping point), and the core's is
1 − (1 − p)^n after n evaluations. The (2I + 1)² "candidates' worth" is
only a low-success approximation of the former, and is not used to
compare.

| Mainnet (M = R = 2^17), 600 s window | Projected | Optimistic |
|---|---|---|
| Oracle T-depth (compute + uncompute) | 4.7×10^8 | 4.6×10^8 |
| Oracle T-count | 1.4×10^14 | 1.4×10^14 |
| One Grover iteration | 4,708 s | 46 s |
| Complete iterations in 600 s | **0** | 12 |
| P(block), one measurement | 0.0002 (one guess) | 0.145 |
| P(block), one CPU core (3,409 evaluations) | 0.565 | 0.565 |
| Logical / physical qubits | 1.3×10^8 / 2.0×10^11 | 1.3×10^8 / 8.0×10^10 |

A fixed window is not a block race. Real intervals vary: if competing
blocks arrive exponentially with mean 600 s, a projected machine gets an
uninterrupted 4,708 s for even one iteration about 0.039% of the time,
before any check of success. A share of mined blocks needs a model of
competing arrivals, when the miner measures, and restarts (Nerem and
Gaur, *Blockchain: Research and Applications*, 2023,
doi:10.1016/j.bcra.2023.100141, discuss why the measurement interval can
differ from the mean block interval); that model is future work. The
estimates are also generous to the quantum miner: they ignore
magic-state supply (1.4×10^14 T gates per 46 s iteration) and the √P
scaling of P machines.

**Other sizes.** M = R = 2^k, optimistic hardware, the same window,
target and single measurement (`bqpcoin pow-quantum` prints the sweep,
from the configured parameters):

| k | Verify (s) | Iterations | P(quantum) | P(quantum, best stop) | P(one core) |
|---|---|---|---|---|---|
| 15 | 0.044 | 52 | 0.995 | 1.000 | 0.964 |
| 16 | 0.088 | 26 | 0.543 | 0.543 | 0.811 |
| **17** (mainnet) | **0.176** | 12 | **0.145** | 0.145 | **0.565** |
| 18 | 0.352 | 6 | 0.041 | 0.041 | 0.340 |

Below 2^16 the **best-stop** quantum probability and the classical one
both approach 1 in a single window, so the window no longer separates
them; it says nothing about rates there. The two quantum columns differ
because Grover overshoots: using every iteration that fits can land past
a peak. At k = 14, all 104 iterations give 0.015, while stopping at 50
gives 0.99995. The best stop compares every reachable peak (a later one
can fall closer to an integer than the first), and the core counts only
evaluations it completes in the window (1,704 at k = 18, not 1,704.5).

**Decision: keep M = R = 2^17, provisionally.** In one fixed window at
launch difficulty, an optimistic machine of 1.3×10^8 logical qubits has
about a quarter of one core's chance of a block, and projected hardware
completes no iteration at all. Going higher buys little and doubles every
node's sync cost. This sets no floor below which the PoW becomes unsafe:
that needs the block-race model above. The margin rests on the published
Keccak-f costs, and the width and gate supply on fault-tolerant QRAM
costing gates in proportion to its size; a cheap passive QRAM, which
Jaques and Rattew judge unlikely, would change the latter. It remains a
cost argument, not a proof of zero advantage.

### "AI fairness"

No known AI technique speeds up evaluating or inverting SHAKE256. The
fairness risks in PoW come from hardware: ASICs and Grover. The design
addresses those directly. AI-driven cryptanalysis is a threat to
*structured* assumptions, and §1 keeps those out of consensus.

### Trade-offs

* **[decision] Verification cost.** PoW is symmetric, so every node pays
  ~176 ms per header. That is ~2.6 CPU-hours per year of chain (52,560
  headers) to sync, and headers verify independently, so they can be checked
  in parallel. Halving M and R halves the cost but weakens the Grover margin.
  A further cost: an attacker can make a node evaluate PoW by sending
  headers. Two defences are built. `submit_block` and
  `precheck_headers` run every cheap check (parent known, continuity,
  expected target, timestamp) *before* evaluating PoW. And the node verifies
  header batches one header per core, banning the peer at the first
  failure, so an attacker wastes at most one batch of our time per IP
  address.

  Two further bounds:
  * **Memory and threads.** Every network-triggered PoW check leases a
    scratchpad from one process-wide pool holding at most one per core
    (`pow::with_scratchpad`). Header batches run on one fixed, process-wide
    set of verification workers, also one per core, instead of threads
    spawned per call. Concurrent syncs from many peers queue jobs rather than
    multiplying threads. PoW memory is at most cores × 8 MiB and PoW threads
    at most one per core, however many peers sync at once. Previously both
    were peers × cores.
    A batch counts as verified only if *every* header produced a passing
    result. A missing result (a job that failed internally) is an internal
    error: nothing is cached or downloaded, and the peer is not blamed.
    Workers catch a panicking job, so the pool never shrinks.
  * **Lower-work branches.** A peer's headers are pre-checked and buffered,
    and their PoW is evaluated, and blocks fetched, only once the branch's
    *claimed* work (from its pre-checked targets) exceeds our tip's. A
    lower-work fork therefore costs only cheap checks and at most 10,000
    buffered headers (about 1.6 MiB) per peer. A peer that exceeds that is
    disconnected without a ban.
    Each new page is checked only against the last buffered header, and its
    work is added to a running total, so a branch costs one check per
    header whatever the page size. The previous version re-checked the
    whole buffer for every page, which was quadratic.
  * **No duplicate work.** Each peer keeps a record of headers whose bodies
    are queued or in flight. Re-announcing one of them is neither new nor
    re-verified, and pages that extend one are checked against it instead
    of triggering a re-fetch. PoW is skipped for headers already verified,
    including by another peer's sync.
  * **Bounded download window.** A branch that passes the work gate is
    verified and scheduled in full, however long it is, so an honest
    heavier fork is never dropped. Its bodies are then fetched through a
    window of `download_window` hashes queued or in flight (default 1,024;
    requests go out 16 at a time), and the rest wait in a backlog that
    refills the window as bodies arrive.
    Verified-but-unfetched headers are capped per peer, sized from the gate
    itself: `max_pending_headers` plus one page (the largest run the gate
    can release), plus one page of slack for new-tip announcements during a
    long download. That is about 14,000 headers, roughly 2.8 MiB. Only a
    peer pushing beyond that is disconnected.
    An earlier version capped scheduling at a fixed 4,000. A heavier fork
    that only overtook our chain after more than 4,000 buffered headers was
    then refused outright, and the peer dropped every time.
  * **Only requested blocks.** A block body is processed only if we asked
    this peer for it, which happens only after the header gate and PoW
    verification. An unsolicited body is ignored, so it can't bypass the
    gate to cost a PoW evaluation and storage.
    **[open]** As a result, a heavier fork that diverged more than about
    10,000 blocks back is not followed automatically. Fixing that needs
    header-only storage.
* **Launch difficulty** (`MAINNET_LAUNCH_EVALS_PER_BLOCK_LOG2` in
  `src/params.rs`). The genesis target expects 2^12 evaluations per block,
  which is ten-minute blocks from about 1.2 CPU cores. `pow_limit` is 16×
  easier, so a network smaller than assumed can still retarget down.
  Earlier drafts used 2^32 evaluations for both, about 24 core-years per
  block, with no way to get easier. The assumption is deliberately low
  because the risks are asymmetric:
  * Too low: the first retarget periods are fast. 1,000 cores would mine the
    first 2,016 blocks in about 20 minutes.
  * Too high: the chain stalls until the first retarget, which with a 4×
    clamp per period can take years.

  **Retarget rules** (consensus rules version 2, committed in
  `Params::consensus_digest`):
  * Arithmetic is exact: `floor(old · actual / expected)` with a 192-bit
    intermediate. The previous overflow fallback divided first and could
    land 241,983 below `floor(old/4)` at the mainnet genesis target.
  * Header pre-checks take their bounds from the same `next_target`
    function, so they can never reject what full validation accepts. That
    disagreement used to get honest peers banned.
  * The measurement window runs from block `max(h − 2016, 1)` to block
    `h − 1`, and the expected time is spacing × the intervals actually
    measured. The window never starts at genesis, whose timestamp is fixed
    long before mining starts: a late launch would otherwise make the first
    retarget 4× *easier* however fast the first period was mined. This also
    removes Bitcoin's off-by-one between 2,016 blocks and 2,015 measured
    intervals.

  **[decision]** Set this to the intended launch hash rate before any real
  launch. The genesis timestamp no longer affects difficulty, but should
  still be set at launch. Another option is a per-block difficulty algorithm, which adapts
  within hours instead of 2,016-block periods.
* **Classical ASIC resistance is modest.** An 8 MiB scratchpad fits in large
  on-die SRAM. Making it RandomX-class (GiB of DRAM) would make verification
  impractical without a light-verification mode. **[open]**

## 5. P2P transport **[built]**

### Corrections to the proposed "ring-free" handshake

* **HQC is not ring-free.** It rests on *quasi-cyclic* syndrome decoding:
  its codes are ideals in F₂[x]/(xⁿ − 1), the code-based counterpart of
  Ring-LWE. (Your parameter table does say "quasi-cyclic codes".) HQC is
  still a reasonable *second, independent* component in a combiner. It
  adds diversity of problem family, but it should not be described as
  unstructured.
* **The genuinely unstructured KEMs** are FrodoKEM (plain LWE) and
  Classic McEliece. McEliece's binary Goppa codes are a hidden algebraic
  trapdoor, but one that has gone unbroken for decades.

### Design (implemented in `src/net/`)

| Role | Primitive | Public key | Ciphertext / signature |
|---|---|---|---|
| Ephemeral KEM (forward secrecy) | FrodoKEM-976-SHAKE ⊕ HQC-192 | 15,632 B + 4,514 B | 15,792 B + 8,978 B |
| Peer identity (mainnet) | SLH-DSA-SHAKE-192s over the handshake transcript | 48 B | 16,224 B per handshake |
| Peer identity (regtest) | SLH-DSA-SHAKE-128f, for fast local tests | 32 B | 17,088 B |
| Record layer | ChaCha20-Poly1305, one key per direction, counter nonces | 32 B keys | +16 B per record |

Notes on the choices:

* **Peer identity is SLH-DSA, as decided.** Authentication therefore rests on
  SHAKE256 alone, the same assumption as consensus. A node ID is the
  `bqp1…` address of its identity key. Peers are given as `NODEID@host:port`
  to pin identities; given only `host:port`, the identity is learned on
  first use.
* **Frodo ciphertext size.** FrodoKEM is the salted (non-ephemeral) variant:
  48 B larger than eFrodoKEM, but safe even if a key were accidentally
  reused.
* **HQC sizes** are from HQC v5 (the FIPS 207 draft). They replace the
  round-4 figures this document gave earlier.
* **ChaCha20-Poly1305** is a symmetric primitive with no algebraic trapdoor.
  256-bit keys leave 128-bit security against Grover.

**Combiner.** `K = SHAKE256("BQPCOIN/p2p-kem/v1" ‖ lengths ‖ K₁ ‖ K₂ ‖ ct₁ ‖ ct₂ ‖ pk₁ ‖ pk₂)`.
Binding both ciphertexts and both public keys keeps the session key secure
under chosen-ciphertext attack as long as *either* KEM is secure.

**Handshake** (`src/net/handshake.rs`):

```text
I → R  M1: magic, version, network_id, nonce_i, ephemeral hybrid public key
R → I  M2: nonce_r, hybrid ciphertext                     R: encapsulate (ms)
I → R  M3: AEAD_hs{ id_I, SLH-DSA_I(H(M1‖M2)) }           I: pays for a signature first
R → I  M4: AEAD_hs{ id_R, SLH-DSA_R(H(M1‖M2‖M3)) }        R: verifies (ms), then signs
traffic keys = SHAKE256(K, H(M1‖M2‖M3‖M4)), one per direction
```

Its properties:

* Forward secrecy: the ephemeral KEM keys are dropped after the handshake.
* Mutual authentication over the whole transcript.
* Identities are hidden from passive observers.
* Network separation: the **network ID** is part of M1 and the
  transcript. It is `Params::network_id` = `H(chain ID ‖ consensus
  digest)`, so two nodes with the same network name and genesis but any
  other consensus parameter different (a different claim snapshot root,
  for one) refuse each other during negotiation. Neither can then relay
  the other a block or claim it would reject, and get banned for it.
* Signatures use a P2P-only FIPS 205 context string, so they can never be
  confused with transaction signatures.
* No downgrade: only the network's identity scheme is accepted.
* Self-connections and duplicate identities are refused.

A mainnet handshake takes **~2.7 s**: two sequential SLH-DSA-192s
signatures. That is acceptable for long-lived peer connections.

**Node** (`src/net/node.rs`):

* **Header-first sync.** It runs in rounds:
  1. Ask for headers using a locator.
  2. Pre-check them cheaply.
  3. Verify their PoW in parallel, one header per core, banning at the
     first failure.
  4. Download the blocks in batches of 16.
  5. Ask for headers again until the peer has nothing new.
* **Relay.** New tips are announced as single headers. Transactions are
  announced by ID and fetched on request.
* **Misbehaviour.** These get a 24-hour IP ban:
  * undecodable messages;
  * headers that fail the pre-checks or PoW;
  * invalid blocks;
  * transactions with forged signatures.

  Benign failures are tolerated: clock skew, orphans, double-spend races.
* **Limits:**
  * per-peer send queues bounded in messages and in **bytes**
    (`NodeConfig::send_budget`, 64 MiB). Messages are encoded once and
    shared: a broadcast block, or a pooled transaction served to many
    peers, is one buffer. Gossip that doesn't fit drops the peer. Answers
    to the peer's own requests wait for room instead, for up to
    `send_stall_timeout` (60 s), and then drop it: a peer that asks for
    more than it reads stalls only its own link. A request that repeats
    a block or transaction ID gets it once;
  * a maximum of 32 inbound peers; a newcomer beyond that evicts one by
    peer diversity (§5b), or is refused if every peer is protected;
  * at most 8 concurrent inbound handshakes;
  * a 30 s handshake timeout;
  * a 5-minute idle timeout, with pings every 60 s;
  * every length prefix checked before allocating.

**Implementation risks** (your open problem 4):

* **Crate maturity.** FrodoKEM comes from `frodo-kem-rs` 0.10 and HQC from
  `hqc-kem` **0.1.0-rc.0** (pinned exactly). Both are pure Rust, by the same
  author, and both verify official known-answer test vectors according to
  their documentation. **Neither has had an independent audit**, and I have
  not verified their constant-time behaviour. The Fujisaki–Okamoto
  implicit-rejection paths in particular need dudect-style testing before
  mainnet. **[open]**
* **Constant-time behaviour at source level.** Both crates' FO checks are
  written to be constant-time: `hqc-kem` compares the re-encryption with
  `ctutils::CtEq` and selects the implicit-rejection key with `CtSelect`;
  `frodo-kem-rs` uses `subtle`-style `ct_eq`. Whether optimised builds
  preserve that is what dudect-style testing of the compiled binary must
  establish. **[open]**
* **This layer can fail without costing coins.** A complete transport break
  costs privacy and eclipse resistance, never funds, because blocks and
  transactions are validated independently of who relayed them.
  Authentication can't provide integrity *after* the handshake if both KEMs
  fall. Node identities are signature keys, which give two peers no shared
  secret to mix into the key schedule, so an attacker holding the session
  key could forge records. Per-record signatures would cost about 16 KB
  each. That is why the design relies on consensus validation, not on the
  transport, for safety.

**Handshake admission (protocol v3).** Before authenticating anyone, a
responder spends about 9.4 ms (measured on mainnet parameters): 8 ms for
the hybrid encapsulation, plus 1.4 ms to reject a garbage SLH-DSA-192s
signature. Without a defence, an attacker could make us spend that for
almost nothing. So:
1. On accepting a connection, the responder sends a **challenge** (M0),
   SHAKE256 of a per-node secret and the current 60-second time bucket.
   It is stateless: nothing is stored per connection.
2. The first message (M1) must echo a current challenge from *this*
   responder (this bucket or the previous one), plus a **work puzzle**:
   SHAKE256 over (a commitment to the whole of M1, a nonce) must have
   `p2p_puzzle_bits` leading zero bits. That is 18 on mainnet, about 2^18
   small hashes or ~90 ms for the initiator, ~10× the responder's cost;
   regtest uses 8.
3. The responder checks both before any expensive work, at the cost of one
   hash of the ~20 KB message plus a few small hashes. It then admits the
   message into a **replay record**, which refuses any M1 seen before.

**What the work buys.** Because the puzzle commits to the responder's own
challenge, a solution is spent on one responder: it is useless at any other
node, and at this one after a single use. Precomputing solutions is limited
to the challenge's 60–120 s lifetime. An earlier version had no challenge,
so one solved M1 could be presented once to every node in the network,
spreading its cost across all of them.

**Replay record.** Entries expire 120 s after admission, which is when their
challenge expires anyway. They are kept in admission order, which is also
expiry order, so purging pops only expired entries from the front. A full
record (100,000 live entries) answers `Busy` immediately, without scanning,
and fails closed until entries expire.

The challenge costs half a round trip, and honest nodes don't notice the
~90 ms next to ~3 s of SLH-DSA signing. Clock skew no longer matters,
because only the responder's own clock is used. A v3 initiator talking to a
pre-v3 responder waits for a challenge that never comes and times out
(30 s), with no ban.

### Toolchain note: LLVM miscompilation workaround

With rustc 1.97 on x86-64, an optimised build miscompiled
`PublicKey::verify_with_context`. Shrink-wrapping placed the inline
stack-probe loop *after* a value had been loaded into `r11`, and the probe
loop uses `r11` as its scratch register. The result was a SIGSEGV on a wild
table load, reproducible in release builds only.

`.cargo/config.toml` disables shrink-wrapping
(`-C llvm-args=-enable-shrink-wrap=false`) for the whole build, and CI now
also runs the test suite in release mode. This should be reported upstream
and removed once a fixed toolchain is confirmed.

## 5b. Peer discovery **[built]**

Implemented in `src/net/addrman.rs` (the address book) and
`src/net/node.rs` (gossip and the connection manager).

**Address entries carry node IDs, and every automatic dial pins one.**
* A gossiped `Addr` entry *must* include the `bqp1…` ID of the SLH-DSA
  identity expected there. An entry without one is a protocol violation.
* The connection manager only dials book entries that have an ID, and pins
  it in the handshake.
* An operator-configured pin (`--seed ID@host:port`) overrides any learned
  identity on **every** dial path (book, anchors, seeds and manual
  `connect`). The pin is resolved once, in the common outbound handshake
  path, on the *canonical* endpoint. An IPv4-mapped IPv6 address is the
  same endpoint as its IPv4 form, and is dialled as IPv4.
* A manual dial that requests a different identity than the configured pin
  is refused (`PinConflict`). Conflicting pins for one endpoint, in any
  address form, are a startup configuration error.
* The address book, peer addresses and the ban list all key on canonical
  endpoints, so the mapped form can't dodge a ban or create a duplicate
  entry.
* An entry's ID is set by the first claim and never changed by later
  gossip. Once a handshake proves it, the entry is *verified*. Verification
  is tracked independently of table membership, so it survives an entry
  sitting in the new table.
* **A false first claim is corrected once.** Suppose an attacker gossips an
  honest endpoint with an ID that will never answer there, before the true
  claim arrives. The pinned dial then fails with the identity actually
  presented. If the entry is unverified and has no operator pin, the book
  adopts the observed ID once and refunds the failed attempt, so the next
  dial reaches the honest node. Verified entries (the tried table, and any
  endpoint a handshake has proved) are never re-pointed, and a second
  correction is refused. A poisoned claim can therefore cost one dial to
  one unverified entry, and nothing else.

Gossip can therefore point a node *at* an attacker's address, but cannot
make an honest or operator-pinned endpoint lead to the attacker, or
re-point an address at an identity that will never answer there.

**Gossip.**
* Protocol version 5. Version 2 added the discovery messages, 3 added the
  responder challenge and work puzzle, 4 added the block-relay-only
  flag in `Version`, and 5 added `GetPool` (see "The mempool across
  restarts"). The handshake rejects a version mismatch before any
  message is exchanged, so old and new nodes part ways without decode
  errors, and without bans.
* `Version` carries the sender's listening port. The receiver pairs it with
  the IP address it actually sees, so nodes never self-report their IP.
* Outbound connections send `GetAddr`. It is answered **once per
  connection** with a random sample of about a quarter of the book (at
  most 1,000), so a peer can't enumerate it.
* An inbound peer's listening address is a self-announcement and is relayed
  to two random full-relay peers. `Addr` batches of at most 10 fresh, newly
  learned entries are relayed the same way.
* Each peer has an address **token bucket** (a burst of 1,000, then 0.1 per
  second). Entries beyond it are dropped unprocessed. Flooding addresses is
  not bannable, but it achieves nothing.

**Address book (eclipse resistance).** Modelled on Bitcoin Core's
`addrman`:
* Two tables. **New** holds addresses only heard about (64 buckets × 16).
  **Tried** holds addresses with a verified handshake (32 buckets × 16).
* Bucket placement uses a keyed hash with a secret per-node key, so an
  attacker can't predict where its entries land.
* One *source* network group reaches at most 16 of the 64 new buckets, and
  one *address* group at most 4 tried buckets.
* An occupied slot is only taken over from a "terrible" entry (stale for 30
  days, or failing repeatedly). A test floods 50,000 addresses from one /16
  and checks that no honest entry is evicted.
* **A verified endpoint the book didn't know** (from a seed or a manual
  connection) goes straight to the tried table if its tried slot is free,
  even when its new-table slot is taken.
* **Tried-slot collisions keep a healthy incumbent.** The newly verified
  address stays, still verified, in the new table. Only a terrible
  incumbent is replaced, and nothing healthy is ever dropped to make room.
* **Source groups are persisted**, along with the secret key, so every
  entry reloads into exactly the slot it held. A restart cannot move an
  entry outside its source's bucket share, or create collisions.
* Timestamps are validated before use: no more than 10 minutes in the
  future, and within the 30-day horizon. All timestamp arithmetic
  saturates, so a hostile value cannot overflow while the book's lock is
  held.
* Network groups are IPv4 /16 and IPv6 /32. Non-routable addresses are
  rejected on public networks; regtest accepts them for local testing.

**Connection manager.** Every 200 ms it tops up to `target_outbound`
(default 8) full-relay and `target_block_relay` (default 2)
block-relay-only outbound connections, with at most 2 dials in flight.
Sources, in order:
1. Anchors: the outbound peers at last shutdown, used once, filling
   block-relay-only slots first.
2. The address book: tried or new with equal probability, skipping retry
   backoff (doubling from 60 s).
3. Seeds, retried every 60 s, and only as a fallback: a node that
   starts knowing peers (anchors or address-book entries) leaves them
   alone for `NodeConfig::seed_fallback_delay` (30 s), so a restart
   doesn't lean on them; a node that starts knowing none (a new data
   directory) uses them at once.

**Seeds** (`src/net/seeds.rs`). Each network's default list is
`Params::default_seeds`, P2P-only (not in the consensus digest, so it can
change without forking anything). Every entry is identity-pinned,
`NODEID@HOST:PORT`, the same form as `--seed`; a unit test checks each
network's entries parse and carry an identity. An IP literal (IPv6 in
brackets, stored bare) is pinned at start. A **name** is resolved by the
node only when it needs seeds, in the background, and again every
`NodeConfig::seed_retry` (60 s) while it still does: DNS that is down at
start, or addresses that change, don't leave a node isolated until a
restart. **Every address** a name resolves to (several, or IPv6 and IPv4)
is a candidate pinned to the seed's identity, each with its own retry, so
a dead first answer doesn't block a live second one; one identity is
dialled through one address at a time, and a second link to it would be
refused as a duplicate anyway. The identity pins a name's answers imply
are rebuilt from each round's answers and published with its
candidates, so a pin leaves with the answer that produced it: when DNS
moves one seed off an endpoint and another onto it, the new one's
identity is accepted there. Configured pins (`--seed` IP literals) last
for the life of the configuration and win over DNS-derived ones; a name
resolving to an endpoint pinned to another node has that answer skipped. Which list the node uses (`seeds::choose`,
unit-tested with a non-empty default list):
* no `--seed`: the network's defaults;
* any `--seed`: those only, replacing the defaults;
* `--no-default-seeds`: none (with `--connect` and `--max-outbound 0`, a
  private network that dials nothing else).

The node prints which it chose (`seeds  N default`, `N given`, or none).
**Regtest's list is empty**, so tests and local networks never dial out
on their own. **Mainnet's is empty until launch nodes exist**; adding one
is a parameters change: the launch node's `node id`, `@`, and a stable
DNS name or IP with the port.

There are **no DNS seeds**: a DNS answer carries addresses, not
identities, so it could hand a new node only unpinned peers. A pinned
entry's name can be re-pointed by whoever controls DNS, but the
handshake then fails rather than connecting to someone else.

It keeps **at most one outbound connection per network group** and never
dials an address or identity it is already connected to, or itself.

The operator's `--max-outbound N` (default 10) caps all of these
persistent connections together: up to 2 of the N are block-relay-only,
never more than half, and the rest are full-relay. With `--max-outbound 0`
the node makes no automatic connections at all, feelers included; manual
`--connect` still works.

**Block-relay-only connections.** The dialler sets a flag in its `Version`
message, and both ends then treat the link as carrying headers and blocks
only:
* no `GetAddr`, `Addr` or transaction messages are sent over it, and any
  received are ignored;
* the peer's listening address is not recorded or relayed.

`Version` must be the first message on every link, and only the first
counts. The link's type belongs to whoever opened it:
* **Inbound:** the node doesn't register an inbound peer until its
  `Version` has arrived (within the handshake timeout, while it still
  holds a handshake slot). The relay mode is therefore known before any
  gossip could reach the peer.
* **Outbound:** the type is the slot we dialled. A responder that sets the
  flag can't turn our full-relay slot into a block-relay one, which would
  make us dial another full-relay peer. Its preference is honoured only
  as "send me no gossip". Gossip on a full-relay outbound link starts
  only once the responder's `Version` has arrived without the flag, so
  nothing is sent while its preference is still unknown.

An attacker watching address and transaction propagation therefore can't
discover these links, so it can't target them for eclipse. They also
can't be used to fill our book with poisoned addresses. Anchors use these
slots first, so a restarted node gets its hidden block-relay links back
from peers it already trusted.

**Feelers.** Every 2 minutes the node makes one short-lived connection to a
random new-table entry. A successful handshake verifies the entry and
promotes it to the tried table, and the link is then closed. The tried
table therefore fills with addresses tested by us, not just ones heard
about. Feelers don't count against the outbound targets or network-group
limits.

**Inbound eviction.** When all 32 inbound slots are full, a newcomer that
passes the handshake and sends its `Version` doesn't get turned away.
Instead one inbound peer is picked for eviction, in the manner of Bitcoin
Core. A feeler hangs up after the handshake and never sends a `Version`,
so it can never cost a node an established peer. Protected from eviction,
in order:
1. the longest-connected peer in each of up to 4 network groups, picked by
   a keyed hash an attacker can't predict;
2. the 4 peers that most recently gave us a new block;
3. the 4 peers that most recently gave us an accepted transaction;
4. the longest-connected half of those remaining.

Among the rest, the youngest peer in the most crowded network group is
evicted. If nobody is left unprotected, the newcomer is refused. An
attacker who floods inbound connections from a few network groups can
therefore only displace its own peers, never the diverse, long-lived or
useful ones.

**Persistence** (in `--datadir`):
* `peers.dat` (format v2) holds the book, including its secret key and each
  entry's source group and verification flag, so bucketing is identical
  after a restart. It is saved every 10 minutes and at shutdown.
* `anchors.dat` holds the outbound peers at shutdown, block-relay-only
  peers first. A restarted node reconnects to peers it trusted before,
  instead of to whatever it hears first.

Both are written atomically (a temporary file, then a rename).

**Not yet:**
* Tor and I2P addresses;
* mainnet seed entries: the plumbing exists, but the list stays empty
  until launch nodes exist. (DNS seeds are left out on purpose; see
  "Seeds" above.)

## 5a. Persistent storage **[built]**

Implemented in `src/store.rs` (the `Store` trait, with `MemStore` and the
redb-backed `DiskStore`). `Chain` records what changed and commits it.

**Memory model.** In memory: the block index (headers, height, cumulative
work and validation status of every stored block), the active chain and
the UTXO set. On disk only: block bodies and undo data. These are read
back when serving peers or disconnecting blocks during a reorg.

**At scale.** Measured by `tests/scale.rs` (ignored; release build, one
million UTXOs from ten 100,000-output coinbases, each to its own address,
on this development container). Memory comes from a counting allocator
that passes every call, `realloc` included, straight to the system
allocator; "peak" is the most allocated at once on top of what was live
before. Times are from a run with the counting switched off
(`BQPCOIN_SCALE_NO_COUNT`).

| | 100,000 UTXOs | 1,000,000 UTXOs |
|---|---:|---:|
| Database on disk | 48 MiB | 514 MiB |
| Held by the open chain (right after `Chain::open`) | 42 MiB | 531 MiB |
| Left once the store is closed (UTXO set, index) | 19 MiB | 306 MiB |
| Restart (`Chain::open`) | 59 ms, peak +42 MiB | 0.91–0.97 s, peak +531 MiB |
| `utxo_digest` | 56 ms, peak +1.5 MiB | 0.72 s, peak +15 MiB |
| `utxo_digest`, encoding the set first (before) | 70 ms, peak +17.5 MiB | 1.04 s, peak +271 MiB |
| `funded_addresses` | 12 ms, peak +8 MiB | 0.28 s, peak +130 MiB |
| One new block on top | 5 ms | 7 ms |

* **The UTXO digest streams the set.** It sorts references to the
  entries (16 bytes each) and feeds their 145-byte encodings into the
  sponge in runs of 32 from a stack buffer (`hash::TaggedHasher`), never
  building the whole encoding. The digest is unchanged: tests pin it to
  the buffered version (`Chain::utxo_digest_reference`), on coinbases,
  on a payment's outputs, after a restart and after a reorg's undo.
* **Restart loads the set once.** The store reads the UTXO table into a
  map sized from its row count and hands it to the chain by move. Before,
  it read the rows into a growing list and the chain copied that into a
  map: at a million UTXOs that peaked at +683 MiB to end up holding the
  same 531 MiB. Inserting while reading is a little slower, 0.91–0.97 s
  against 0.77–0.82 s, a cost paid once per restart.
* **The digest is a diagnostic.** `gettxoutsetinfo` holds the chain lock
  while it computes the digest, about 0.7 s at a million UTXOs, so blocks
  wait that long. Hashing a copy instead would mean copying about 300 MiB
  first. It is never called on a node's own schedule, only on request.

**One atomic commit per block.** `submit_block` tracks every index entry,
UTXO, undo record and active-chain height it changes. At the end it writes
their *final* values in a single redb write transaction, which is fsynced
before returning. Consequences:

* A crash leaves the database at the last fully processed block. It is
  never half-way through a block, and never in the middle of a reorg.
* A reorg that fails part-way and rolls back writes nothing spurious,
  because only final values are written.
* A restart loads the snapshot **without re-validating**: no PoW or
  SLH-DSA work. Loading checks that the database belongs to this network
  and format version, that the active chain starts at this network's
  genesis, is linked, and agrees with the block index.

**Failure policy.** If a read or commit ever fails, memory may be ahead of
disk. The chain then refuses all further work (`ChainError::Storage`) and
does not commit. A restart recovers the last committed state, which a
failure-injection test exercises. The node logs the failure as fatal and
does not blame the peer that sent the block.

**Tables.** `meta`, `blocks`, `index`, `active` (height → hash),
`utxos` (outpoint → entry), `undo` and `nullifiers` (claimed snapshot
entries and used one-time leaves). The database file is locked to one
opener at a time.

* **`meta`** holds the chain ID, the format version (currently 4), and a
  versioned digest of **every consensus parameter**
  (`Params::consensus_digest`). Reopening refuses any database created
  under different rules, even with the same network name and genesis.
  P2P-only settings are excluded from the digest.
* **The metadata is written in the same transaction as the genesis block.**
  A crash during creation leaves either nothing or a complete database.

**Undo records** are an ordered log of individual UTXO changes (`Created` /
`Spent`) and are reverted newest-first. An output created and spent within
the same block therefore nets out exactly. An earlier draft stored "spent"
and "created" as two separate lists, and it resurrected such outputs when a
block was disconnected or failed validation.

**Node data directory** (`--datadir`):

* `chain.redb` holds the chain database.
* `identity.key` holds the 64-byte node identity seed, created on first
  start with mode 0600, so a node's ID is stable across restarts.

**Not persisted (yet).** The ban list, and the (bounded) signature, claim
and PoW verification caches.

**Ledger digest.** `Chain::utxo_digest()` is SHAKE256 over the sorted UTXO
set. Tests use it to check that a restarted chain, and a disk-backed chain
against an in-memory one, agree exactly. It is also the natural starting
point for a future UTXO commitment.

### The mempool across restarts **[built]**

The pool (`src/mempool.rs`) holds at most a **byte budget** of serialized
transactions (300 MB by default, `NodeConfig::mempool_max_bytes`). When
full, a new transaction gets in only by paying a higher fee rate than the
lowest-rate entries it evicts (`MempoolError::Full` otherwise, or when it
alone is larger than the budget). Before, the pool had no bound. A
transaction larger than a block template is refused outright
(`MempoolError::TooLargeForBlock`), as above.

A node with a data directory keeps its pool in `<datadir>/mempool.dat`:

* **Format:** the magic `BQPMEM1` and a version byte, the chain ID (which
  commits to the network and genesis), a count, the transactions with
  their witnesses, and a tagged checksum. Transactions are in arrival
  order. Every pooled transaction spends confirmed outputs only (no
  unconfirmed chains), so any order loads; arrival order would also put a
  parent before its child.
* **Saving:** at shutdown and every ten minutes, written atomically (a
  temporary file, flushed, renamed over) and owner-only. The pool is
  copied under the state lock and encoded, hashed and written without it,
  so block processing and admission never wait on the disk; writers are
  serialized, so snapshots reach the file in the order taken.
* **Loading:** at start, **every transaction is checked again as if new**,
  through the pool's own admission path: one spent, confirmed or
  double-spent while the node was down, an LMS leaf or a snapshot entry
  recorded on chain meanwhile, a timelock a reorg undid, or a transaction
  the budget no longer fits is skipped and counted (`LoadReport`). The
  whole file is refused, with nothing added and the start going on, if it
  is larger than the budget allows (not even read), not a mempool file of
  this version, saved for another chain, truncated or damaged. It is read
  through one handle and a limit (the size checked is the size read), its
  framing checked before anything is allocated per entry, and every
  transaction decoded (and dropped) before any is added; the admission
  pass then decodes them again one at a time from the same bytes, so at
  most one decoded transaction is held at once.
* **Relay:** when a full-relay peer's handshake completes, the node
  announces its pool (`InvTx`, in batches of `MAX_INV`), and the peer
  fetches what it lacks. A restarted node's reloaded transactions reach
  the network that way; so does any pool to a newly connected peer.
  Every inventory the node sends, at handshake or when deferred
  transactions enter at a new tip, is split at `MAX_INV` (a larger one
  would get it banned).
* **Inventory held while syncing.** While the receiver is still
  downloading from a peer (a header page asked for and unanswered, more
  to ask for, or blocks queued, in flight or in the backlog), what that
  peer announces is remembered (at most 4,000 IDs per peer,
  `NodeConfig::max_announced_while_syncing`) rather than requested: its
  transactions may spend outputs in blocks not yet here. Once caught up
  with that peer, the receiver asks for them, on the same connection,
  however far behind it started. If more was announced than it could
  remember, it then also sends **`GetPool`**, and the peer announces its
  whole pool again; it is sent after the `GetTxs`, and the peer answers
  in order, so what those fetch is already in the pool and isn't asked
  for twice. A whole-pool announcement is large, so it is rationed:
  a node sends one peer `GetPool` at most every `GETPOOL_INTERVAL`
  (10 minutes; an overflow too soon after the last waits for a later
  catch-up, at the next block) and answers one peer's at most every
  5 minutes (a repeat is ignored, not punished), and only on full-relay
  links.
* **A reorganisation's losing branch.** The transactions of blocks a
  reorganisation takes off the active chain (`Chain::take_reorged_out`,
  oldest block first) go back into the pool, or into the deferred set if
  refused only for where the chain is, and those that enter are announced.
  So a payment confirmed only on the losing side of a partition is mined
  again on the winning side, not lost. Those the new branch confirmed, or
  conflicts with, are refused. The losing branch is read a block at a time
  and collected within a byte budget (`DEFAULT_REORG_RECOVERY_BYTES`, 32
  MiB, two full blocks; `Chain::set_reorg_recovery_bytes`), oldest block
  first so parents come before their children, so a deep reorg can't hold
  an unbounded amount in memory before the mempool's own budget applies. A
  pending payment whose parent the reorganisation took off the chain loses
  its input only until the parent confirms again: it waits in the deferred
  set instead of being dropped, and enters once the parent is mined.
* **Deferred transactions.** A peer still catching up gets the
  announcement before the blocks that fund those transactions; a peer a
  block behind gets a payment from a coinbase not yet mature for it; a
  policy spend can arrive before its timelock. A transaction refused only
  for such a reason (a missing input, an immature coinbase, a timelock not
  reached) is kept, not dropped (`mempool::Deferred`, node-wide, 16 MiB,
  the oldest evicted first) and tried again at **every new tip**: a
  state-only check first, then full admission, and relay once it enters.
  It is dropped when it enters, fails for another reason, or 200 blocks
  pass; the inventory held while syncing keeps that age limit from
  mattering during a long catch-up. Nothing is downloaded again, and
  announcements of deferred transactions aren't requested again.
* **A clean stop** (Ctrl-C or SIGTERM on Linux, or the `stop` RPC) runs in
  one order, owned by `Node::shutdown`: the RPC first (no new connections,
  open ones closed and drained; a `generatetoaddress` in progress stops
  within one PoW evaluation), then admission stops (checked under the state lock,
  for transactions and for blocks, local or from peers, so neither the
  pool nor the chain changes after), peers are disconnected
  and the node's threads joined, then **one** final mempool save, then
  the chain database is closed. A failed final save is an error exit
  (status 1). The signal handler only sets an atomic flag (the code
  base's second `unsafe`), which the main loop checks every 200 ms. A node killed
  otherwise loses at most the last ten minutes of its pool; the chain
  database is crash-safe regardless.
* **Output:** the node's status lines and its `--verbose` log ignore a
  closed standard output or error, so a node in the background, its
  output piped to something that exits, keeps running (`println!` and
  `eprintln!` would panic on the broken pipe).

*Tests:* `tests/mempool.rs` (a round trip in arrival order, owner-only
and atomic; transactions confirmed or double-spent meanwhile skipped and
counted; another chain's, damaged, truncated, foreign, other-version and
over-budget files refused whole; the budget evicting the lowest rates and
refusing a lower one or one larger than the budget; eviction all or
nothing; an evicted LMS transaction's one-time leaf freed and the
transaction taken again later);
`tests/node_mempool.rs` (a node restarted from its data directory reloads
its pool and announces it to a reconnecting peer, which fetches the
payment it missed; a damaged file ignored; a peer still behind the
funding block getting the payment once caught up, and one whose funding
block is pages of headers away; a payment from a coinbase a block short
of maturity arriving when it matures; a receiver more than 200 blocks
behind getting the payment once caught up, on the original connection;
a receiver that remembers only 2 of 3 announced payments getting all
three through `GetPool`; shutdown saving everything
accepted and accepting nothing after); `tests/mempool.rs` also covers the
deferred set (entering when due, kept until then, expiring, the oldest
evicted); `tests/node_lifecycle.rs`
(the binary: `stop` and SIGTERM each save the pool for the next start,
`stop` closing an idle RPC connection rather than waiting it out, `stop`
cutting a `generatetoaddress` of 1,000 blocks short (the restarted chain
below that) and starting again on a consistent chain, and a
node started, or restarted verbose, with its output closed keeps
running). Each guarantee's
test fails without it (checked by mutation).

### Local mining **[built]**

`--mine-to` mines on its own thread, so the node's control loop answers
a stop request during a search. Every search (`Node::mine_block_until`,
used by `--mine-to`, `generatetoaddress` and `Node::mine_block`) checks
before **every** PoW evaluation, so at mainnet's calibration (~176 ms
per evaluation, a search averaging minutes) it reacts within one:
* **shutdown, or the caller's stop request** (`generatetoaddress` passes
  the RPC's shutdown flag): the search is abandoned and nothing is
  submitted;
* **a new tip** (from a peer, or another local submission; the node bumps
  an atomic tip counter, so the check takes no lock): the template is
  rebuilt on it, so no work goes on a stale parent;
* **`NodeConfig::template_refresh`** (30 s) since the template was
  built: it is rebuilt, picking up transactions that arrived meanwhile.
  A rebuilt header that differs from the last one only in its nonce (the
  same parent, transactions and timestamp, as when the chain's minimum
  timestamp is ahead of the clock) resumes at the next untried nonce
  instead of searching the same ones again. Each search keeps that point
  to itself, so two miners on one node (different payouts) can't restart
  each other's searches. A refresh comes only after at least one nonce
  per template, so even a zero interval makes progress. The template's
  timestamp is the clock, but never below the chain's next minimum
  (median time past + 1).

A win is checked again before it is submitted: a stop request that came
during the winning evaluation is honoured (nothing submitted), and the
block is submitted only if its parent is still the active tip, checked
under the same state lock submission takes. Otherwise the miner starts
over on the new tip, so `generatetoaddress` never returns a side-branch
block as one it generated. The miner has just seen that exact header meet
its target, so its PoW isn't evaluated again under the state lock (about
176 ms at mainnet's calibration). At shutdown the `--mine-to` thread is
told to stop (it gives up within one evaluation, or 100 ms of its wait
between blocks) and joined before the RPC and the node stop.

One 8 MiB scratchpad is reused across templates and blocks rather than
allocated per search. *Tests:* `tests/node_mining.rs` (shutdown and a
stop request each ending a search no nonce could finish, within seconds
and with nothing submitted; a competing block submitted during a search
moving the miner onto it, the block it finds extending the new tip; on a
regtest variant where every nonce wins, a stop request during the
winning evaluation submitting nothing, and a competing block arriving
during it moving the miner onto it; across a dozen refreshes of a header
held fixed, the next nonce equal to the evaluations run, and the same for
each of two concurrent miners with different payouts; a zero refresh
interval still mining a block);
`tests/rpc.rs` (an RPC shutdown ending an unfinished `generatetoaddress`
promptly, the call answered "shutting down"); `tests/node_lifecycle.rs`
(a `--mine-to` node mining, answering its RPC and stopping cleanly).

## 5c. The testnet **[built]**

`Params::testnet()` (`--network test`): the public test network. It runs
**mainnet's rules**: the same spendable schemes (192s, the LMS hybrid,
256s; no 128-bit-category keys), the full 8 MiB SeqMem-SHAKE PoW at
mainnet's launch difficulty (about 12 core-minutes per block), 192s P2P
identities, 18-bit handshake work, 100-block coinbase maturity, and no
snapshot (BTC claims disabled, as on mainnet). Under its own identity:
* name `bqpcoin-testnet-1`, genesis 2026-12-01, P2P port 19333 (RPC
  19334), so its chain ID, network ID and ports differ from mainnet's and
  regtest's;
* for a small, changing set of miners, it retargets every 144 blocks
  (about a day) and its PoW floor sits 2^8 below launch difficulty;
* a public network's peer rules: no loopback or private peers, one
  outbound peer per network group. `--local-peers` relaxes both, to run
  several nodes on one machine;
* default seeds: none until hosted testnet nodes exist.

**Reset.** Bump the generation in the name (`bqpcoin-testnet-2`) and set a
new `genesis_time`. The chain ID commits to both, so after a reset nothing
signed before it verifies (a payment can't spend the same output again),
and the old mempool file and partial transactions are refused as another
chain's. *Tests:* `tests/testnet.rs` (mainnet's rules under its own name,
IDs and ports, and a public network's peer rules; a payment signed before a
reset, with the same name and a new genesis, refused as a bad signature
after it while a fresh one is valid; a renamed generation a new domain; a
testnet signature verifying on no other network); `tests/node_lifecycle.rs`
(the client reaching a testnet node only with `--network test`).

**Rehearsal.** `scripts/rehearsal.sh` runs five nodes from empty data
directories, on regtest so CI can (the testnet's real PoW takes minutes
per block): a seed and three nodes bootstrapping from it; a late joiner
syncing (time reported); payment 1 relayed and mined by another node; the
seed stopped, the rest still relaying and mining; a partition into two
mining sides, payment 2 confirmed on the lighter one; rejoining, every
node converging on the heavier side's tip and UTXO digest, payment 2
returned to the pool, relayed and mined again, and the payee's balance
holding both payments. It reports each node's peak memory and
verification-cache sizes. Peak memory is sampled before every stop and at
the end, so the peak across restarts counts initial sync (where creating
a wallet, with its 64 MiB password hash, dominates). `getinfo` reports
`verification_caches`; the UTXO digest is a separate, explicit diagnostic,
`gettxoutsetinfo` (it sorts and hashes the whole set), returned with the
tip it belongs to. CI runs it.

**Under the testnet's rules.** `scripts/testnet_rehearsal.sh` runs the
hosted runbook below on one machine, on `Params::testnet_rehearsal()`
(`--network test-rehearsal`): the testnet's rules (100-block maturity,
retargets every 144 blocks, its schemes, identities and peer rules, hence
`--local-peers`) with regtest's cheap PoW and an easy genesis target, under
its own name, chain ID, network ID and port, so nothing crosses to the
testnet. Its nodes mine with `--mine-to`, as hosted miners do, and are
paused at every checkpoint. CI runs it. It checks:
* the payer's coinbase from block 1 is spendable at tip 100 and not at
  tip 99, and its wallet stays locked until then (the address comes from
  `wallet create`; a locked wallet hands out no new address);
* a late joiner syncing 100 blocks (time reported);
* the first retarget on every node: blocks 1 to 143 come far faster than
  600 s apart, so block 144's target is exactly a quarter of the genesis
  target (`next_target` at tip 143, and each node's tip after it);
* losing the seed, a partition into two mining sides, and rejoining onto
  the heavier side's tip and UTXO digest, the losing side's payment
  returned to the pool and mined again, the payee holding both payments.

**Hosted runbook.** On five hosted `--network test` nodes (S, the seed;
A, the payer and first miner; B; C, the payee; D, the late joiner), the
same sequence as the script, at the testnet's real PoW: about 12
core-minutes per block at launch difficulty, so the first 100 blocks are
about 20 core-hours and the run takes a day or two.
Every node runs with a reachable P2P address and a persistent data
directory (`--listen 0.0.0.0:19333 --datadir DIR`: the defaults are
loopback and, without `--datadir`, in memory). The CLI unlocks a wallet for
300 seconds by default and a restart locks it again, so A unlocks just
before each payment.
1. **Start.** S with `--no-default-seeds`; A, B and C with `--seed`
   pinned to S. Create A's and C's wallets (`wallet create`, which prints
   the address) and restart A with `--mine-to` that address and
   `--mine-paused`.
2. **Mine to maturity, wallet locked.** `rpc setmining true 100` on A.
   A budget counts only that node's own blocks accepted as new tips (not
   peers', not searches given up), so with several miners, pause each
   (`setmining false`) once the height is reached instead. Leave A's
   wallet locked: check `wallet balances` until `spendable` covers the
   first payment (at tip 100, a block-1 coinbase).
3. **Checkpoints.** Before each check, pause every miner. A pause that has
   returned is final: the miner submits nothing found before it, so the
   height stays put. Then compare `gettxoutsetinfo` (tip and UTXO digest
   together) on every node, and record `getinfo`'s height, `target` and
   `next_target` (read together with the height), `verification_caches`,
   and the process's peak memory.
4. **Late joiner.** Start D with `--seed` S once the chain has 100
   blocks; record its sync time.
5. **Payment 1.** `wallet unlock` on A, pay C, and mine one block
   (`setmining true 1`); checkpoint, and check C's confirmed balance.
6. **The retarget.** Mine to tip 143 exactly (`setmining true N`),
   checkpoint, and record `next_target`. Then mine two blocks, checkpoint,
   and check every node's `target` equals it. On the real testnet the
   first period's span sets it, between a quarter and four times the
   genesis target.
7. **Seed loss.** Stop S, mine a block, checkpoint.
8. **Partition.** Split A–B from C–D: restart each with
   `--max-outbound 0` and `--connect` only to its side, A and D with
   `--mine-to` and `--mine-paused`. `wallet unlock` on A again (the
   restart locked it), pay C, and mine one block on A. Check payment 2 is
   confirmed there: gone from A's and B's pools, its change an unspent
   output of A's wallet. Mine more blocks on D, and record the C–D
   checkpoint (height and tip).
9. **Rejoin.** Restart A connected to both sides. Check every node
   converges on exactly the recorded C–D tip and UTXO digest, and that
   payment 2 is back in D's pool. Mine one more block on D, checkpoint,
   and check C's confirmed balance holds both payments.

The numbers to record for sign-off: the build commit, D's sync time, the
height and tip at each checkpoint, the targets around block 144, each
node's peak memory and verification caches, and the final tip and UTXO
digest.

## 6. Migrating BTC value: claim proofs **[in progress]**

ECC signatures prove nothing once ECDLP ∈ P. Claims must instead prove
knowledge of a **hash preimage** that the attacker cannot compute. The right
proof depends on whether the public key has been *exposed*.

| Snapshot output | Public key on chain? | What adversary A knows | Sufficient claim proof |
|---|---|---|---|
| Unspent P2PKH with a **compressed** key, and native P2WPKH, whose key was **never revealed in any format** | No (only HASH160 of the 33-byte compressed key) | Nothing usable | Knowledge of *k* with HASH160(compress(k·G)) = the output's hash. **Built** (`stark::claim`) |
| Unspent P2SH-P2WPKH whose key was never revealed in any format | No (only HASH160 of the redeem script `0x0014 ‖ HASH160(compressed key)`) | Nothing usable | As above, plus a second HASH160 in the same proof: of the 22-byte redeem script built from the inner hash, which must equal the output's script hash. **Built** (`stark::p2sh_p2wpkh`) |
| Unspent P2PKH with an **uncompressed** key, never revealed in any format | No (only HASH160 of the 65-byte key `0x04 ‖ x ‖ y`) | Nothing usable | Knowledge of *k* with HASH160(uncompressed(k·G)) = the output's hash: SHA-256 over two blocks (65 bytes don't fit one). **Built** (`stark::p2pkh_uncompressed`) |
| P2PK, reused addresses, P2TR, and *any* output whose key was revealed by spending an output in another format | Yes (**every P2TR output exposes its tweaked key**) | *k* | Knowledge of a seed or chain code *above a hardened derivation step* |
| Exposed, non-HD (raw random keys, early wallets) | Yes | *k*, which is everything | **None exists**: indistinguishable from the thief (your open problem 1) |

**Exposure is a property of the key, not the address.** One key controls
outputs in several formats, all derived from the same public key:
* P2PKH with the compressed or uncompressed encoding;
* native P2WPKH;
* P2SH-P2WPKH.

Spending any one of them reveals the public key, and adversary A computes
the private key from it. A can then produce a valid claim for every
*other* output of that key, including ones whose own address was never
used. So an output is unexposed only if its key was never revealed
anywhere on chain, in any format.

`src/snapshot.rs` applies this rule ahead of the consensus side. Given
every public key revealed on chain, `snapshot::classify` derives the
output hash each key determines in all four formats, and flags matching
snapshot outputs as exposed. Those fall under the exposed-key policy
rather than the unexposed-output claims.
* Keys come in either SEC1 encoding, or **x-only** (BIP 340, 32 bytes):
  Taproot output keys, internal keys revealed by script-path spends, and
  Tapscript keys. Each is parsed and checked to be on the curve.
* **Both parities are exposed**, `P` and `−P`, whatever the encoding. An
  x-only key fixes the point only up to sign. And whoever recovers `k`
  for `P` knows `n − k` for `−P`, whose encodings, and so whose output
  hashes, differ (`snapshot::outputs_exposed_by`).
* Producing the list of revealed keys from the BTC chain (every input
  and witness that shows one, every P2PK, bare-multisig and P2TR output)
  is the snapshot builder's job, outside this crate **[decision]**.

A regression test covers one key with three outputs. Its legacy P2PKH
output was spent, revealing the key; its native P2WPKH and P2SH-P2WPKH
outputs were never touched. All three are flagged, while another key's
outputs are not. Revealing the *uncompressed* encoding exposes the
compressed-key formats too. A second test reveals one key as x-only, as
compressed, as uncompressed, and as its negation's compressed encoding:
each exposes all eight outputs of `k` and `n − k` (`n − k` computed with
`k256`), and leaves another key's outputs alone.

Refinements to the proposal:

* **Unexposed outputs don't need the seed at all.** The attacker never sees
  *Q*, so knowledge of *k* alone authenticates the owner. That gives a
  smaller circuit: one secp256k1 scalar multiplication, then SHA-256 and
  RIPEMD-160.
* **Exposed HD outputs don't need the full PBKDF2 either.** The circuit can
  take the 512-bit BIP-39 *seed*, the output of PBKDF2 rather than the
  mnemonic, as its witness. The seed is exactly as secret as the mnemonic,
  so this drops ~4,096 SHA-512 compressions (2,048 PBKDF2-HMAC iterations)
  from the circuit. What remains is BIP-32 HMAC-SHA512 steps, at least one
  of them hardened; a non-native secp256k1 scalar multiplication; and
  HASH160.
* **Caveat for exposed HD outputs:** if an xpub *above* the hardened step
  has leaked, adversary A can compute every sibling private key, but still
  not the hardened parent's chain code. The claim stays sound as long as
  the proof goes through a hardened step whose parent chain code never
  left the wallet.
* **The claim must bind the BQPCoin destination address and the snapshot
  output as public inputs.** That prevents front-running and replaying the
  proof. Consensus tracks claimed snapshot outputs, so each can be claimed
  only once.
* **Zero knowledge is mandatory, not optional** (your open problem 2).
  Without trace and FRI blinding, the proof can leak witness bits, and here
  the witness is the user's seed. The chosen prover's ZK mode must be
  verified, or added, before any claim circuit is written.
* **Prover hash.** SHAKE256 or SHA3-256 for consistency with §1, or BLAKE3
  if prover speed requires it. **Algebraic hashes** (Poseidon, Rescue) are
  excluded: they bring back the algebraic structure §1 removes. Target at
  least 128-bit conjectured soundness for the STARK.
* **Snapshot policy for exposed raw keys** is a governance decision as much
  as a cryptographic one. The options are to exclude them, to require an
  earlier timestamped commitment, or to make them claimable only after a
  long delay (which still loses to the thief). **[decision]**

### The proof system **[built]**

Implemented in `src/stark/` on Plonky3 (`p3-uni-stark`), pinned exactly at
`0.9.0-rc.2`, a release candidate, so the proof format can't change
underneath us. Winterfell 0.13 was the other candidate, but it has no
zero-knowledge mode. Claim proofs are consensus-visible, so the proof
system is versioned (see "Smaller proofs: proof system v2" below).

| Choice | Value | Why |
|---|---|---|
| Field | Goldilocks (2^64 − 2^32 + 1); challenges in its degree-5 extension (~2^320) | Fast 64-bit arithmetic; the extension keeps the DEEP and batching rounds far from binding |
| Merkle commitments | Keccak-f[1600] sponge, SHAKE256's rate and capacity, 384-bit digests | Non-algebraic. 192-bit collision resistance classically, 128 under BHT |
| Fiat–Shamir | SHAKE256, tag `BQPCoin/stark/transcript`, 64-byte squeezes | The transcript starts from the proof-system version (`BQPCoin/stark/v2`), the FRI profile, the statement and its context (for a claim: snapshot output and destination), all length-prefixed. A proof made for one context or profile fails for any other |
| Zero knowledge | Hiding FRI PCS (randomised trace and quotient, 5 random codewords) and salted Merkle leaves (256-bit salts) | Seeded from the OS for every proof. A non-hiding PCS is a compile error |
| FRI | A named profile (below). Default `conjectured-128-r64`: rate 1/64, 22 queries, no grinding, folding arity up to 8 | Proof size is nearly `width × (8·queries + 80)` bytes, so fewer queries at a lower rate shrink every proof; the rate also allows degree-16 constraints |

**Security: what the figures are.** Every figure below is a **Plonky3
estimator result** for the FRI-based IOP, computed by a test for each
circuit. The estimator is given:
* the commitment hash's collision resistance, capped at 128 bits (its
  BHT figure for 384-bit digests);
* the query grinding, credited in full. Against Grover it is worth about
  half, so the tests also report the figure at half credit.

These are not an end-to-end bound against a quantum adversary. The
soundness of *multi-round* Fiat–Shamir in the quantum random-oracle model
([Don–Fehr–Majenz, arXiv:2003.05207]) is not established here for this
protocol, and remains open.

| SHA-256 circuit, Plonky3 estimator | `conjectured-128-r64` (default) | `proven-128` (candidate) |
|---|---|---|
| FRI | rate 1/64, 22 queries, no grinding | rate 1/64, 43 queries, no grinding |
| Conjectured | 128 bits (no grinding to discount) | 128 bits |
| Proven (list-decoding) | 65 bits | **128 bits** |
| Hiding mask rows used (of 128) | 64 | 106 |
| Proof size | ~175 KB | ~295 KB |
| Prove / verify (release) | ~0.29 s / ~2.5 ms | ~0.27 s / ~3.2 ms |

The default was `conjectured-128` (rate 1/16, 29 queries, 16 bits of
grinding) until proof system v2. At rate 1/64 a query is worth 6 bits
instead of 4. **Choosing the query count** (PR #11 review), measured on
every claim circuit at rate 1/64:

| Queries, grinding | Compressed key | Uncompressed key | P2SH-P2WPKH | Conjectured (grinding at half credit) |
|---|---|---|---|---|
| 19, 16 bits | 597 KB | 688 KB | 765 KB | 128 (121) |
| 20, 16 bits | 621 KB | 713 KB | 792 KB | 128 (127) |
| 21, 16 bits | 645 KB | 738 KB | 822 KB | 128 (128) |
| **22, none (default)** | **663 KB** | **760 KB** | **850 KB** | **128 (128)** |

With no grinding, the 128 bits don't depend on how grinding is credited
against Grover, as for `proven-128`. That costs about 3% over 21 queries
with grinding, and a test asserts the half-credit figure.

The estimator's reference ([2025/2010]) recommends proven bounds for
deployment. `proven-128` is a tested replacement: a test generates and
verifies a proof under it, and checks 128 proven bits. Choosing it as the
default is deferred to the full claim circuit, whose cost it scales.

**The hiding budget limits the queries.** Each opening discloses mask
evaluations. The pinned PCS therefore requires `2·(queries + 5·points)`
mask rows: 5 is the extension degree, and the trace is opened at 2 points.
The mask has as many rows as the trace. A 128-row trace thus allows at
most **54 queries**. The default's 22 leave room to double them (44), and
`proven-128` uses 43. A test
pins `FriProfile::max_queries` to the PCS itself (54 queries prove, 55 are
refused), and the prover refuses a profile that doesn't fit. Taller
circuits get proportionally more room.

**Verifier boundary.** The wrapper doesn't trust the proof's stated height:
`degree_bits` must be this statement's (7 for the trace, plus 1 for
hiding), or the proof is refused before Plonky3 sees it. A proof also has
exactly one accepted byte encoding: the decoder re-encodes what it decoded
and requires an exact match. That refuses trailing bytes and non-minimal
integer encodings, which postcard's decoder alone accepts.

**Zero knowledge, status (open problem 2).** Plonky3 has a hiding mode, and
the configuration can't be built without it. Each proof draws fresh
randomness, and a test checks that proving the same witness twice gives
different proofs. Hiding FRI itself has not been independently reviewed.
That review remains a prerequisite before any real seed is used.

**The SHA-256 gadget** (`src/stark/sha256.rs`) proves "I know a message of
`len` ≤ 55 bytes whose SHA-256 is `digest`". This is one block, enough for
the 33-byte compressed public key inside HASH160.
* The trace has 128 rows, one per round, and 322 columns:
  * state words as bits;
  * the message-schedule window as words, with bit decompositions only
    where σ0, σ1 and range checks need them;
  * carries for every addition mod 2^32.
* Constraints have degree at most 3, before selectors.
* The length is a parameter of the AIR. It fixes the padding through
  periodic columns, so a proof for one length fails for any other.
* Tests check the following:
  * the reference implementation against `sha2`, at every length;
  * that honest traces satisfy every constraint;
  * that edits to the message, padding, bits, carries, state, schedule and
    range break at least one constraint;
  * that proofs bind digest, length, context and profile;
  * that tampered, extended or non-canonical proof bytes, and a wrong
    proof height, are rejected.

**The RIPEMD-160 gadget** (`src/stark/ripemd160.rs`) computes one block's
compression in 292 columns:
* the message block as 16 little-endian words, constant across rows;
* for each of the two lines, `b c d` as bits (the boolean functions read
  them), `a e` as words, the pre-rotation sum `v` as bits, and the
  carries;
* the carries of the final three-term combination.

One row is one step of both lines. Each step's message word, constant,
boolean function and rotation (5 to 15) is a public schedule. It is
supplied by periodic one-hot selectors, so every row runs one constraint
polynomial: degree 3 for the boolean functions, one more for a selector.
The step's output `T` is the next row's `b`, so it needs no columns of
its own. The gadget leaves the message to its caller. A test-only harness,
with block and digest public, checks it on its own.

**HASH160** (`src/stark/hash160.rs`) proves **knowledge of a 33-byte
HASH160 preimage**: "I know 33 bytes whose HASH160 is `h`".
* The AIR fixes the length and checks both hashes. It does **not** check
  that the input is a valid compressed secp256k1 key: neither the prefix
  byte nor that the x-coordinate is on the curve. A test proves the
  relation for an off-curve x-coordinate and for a 0x05 prefix.
* It is the hash half of the claim for compressed-key P2PKH and native
  P2WPKH outputs. Key validity comes from the next gadget, which derives
  the compressed encoding from the private scalar inside the same proof.
* One 128-row trace holds three column groups side by side, 678 columns in
  all: the SHA-256 gadget (its padding fixed for 33 bytes), the RIPEMD-160
  gadget, and 64 link digits.
* The link digits (base 16, range-checked, 8 per word) decompose
  RIPEMD-160's message words 0–7 on every row. A byte is two whole
  digits, so the byte-swapped words are linear in them; they are what
  SHA-256's row-64 feed-forward must equal: SHA-256 output is big-endian,
  and RIPEMD-160 reads little-endian. (Bits did this until proof system
  v2, at four times the columns.)
* Words 8–15 are the fixed padding of a 32-byte message.
* The public values are the HASH160's five little-endian words.

Tests:
* the reference implementations against `sha2` and `ripemd`;
* honest traces satisfy every constraint;
* tampering with either gadget, its padding or the link breaks a
  constraint;
* a trace whose RIPEMD-160 half is fully consistent, but for an input other
  than the preimage's SHA-256, fails **only** at the row-64 digest check: the
  link alone binds the two hashes;
* a value-preserving edit of one byte's two link digits (d₀ + 16, d₁ − 1)
  on every row fails **only** the range checks. Without them each word's
  digits would have many field solutions, and the link would bind
  nothing;
* proofs bind hash, context, profile, statement and height.

| HASH160 proof (release build) | `conjectured-128-r64` (default) | `proven-128` |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~333 KB (was ~370 KB) | ~576 KB |
| Prove / verify | ~0.74 s / ~6 ms | ~0.72 s / ~7 ms |

Proof size grows with trace width: a uni-STARK commits every column on
every row, even columns only read on one. (v1: ~370 KB. This relation is
not a claim; its degree-16 link checks add quotient chunks, so it gains
less from the narrower link than the claims do.)

**The secp256k1 gadget** (`src/stark/secp256k1.rs`) computes k·G and its
compressed encoding.

*The computation.* The scalar is split into 64 4-bit windows. Row `t`
adds one public table point to the accumulator: `acc_t = acc_{t+1} + P_t`,
running from row 65 up to row 0.
* `P_t = (w + 1)·16^(t−1)·G` for that row's window `w`, chosen from 16
  periodic candidates by a one-hot. The `+1` keeps every entry finite.
* The accumulator starts at `S + C`. `S` is an offset point with a
  hash-derived discrete log. `C = −(Σ 16^i)·G` cancels the `+1`s.
* Row 0 adds `−S`, so the result, k·G, lands on row 0: the row holding
  SHA-256's message words. No copy columns are needed.

*Non-native arithmetic.* Each coordinate mod p is 16 limbs of 16 bits,
held as 4 base-16 digits each, range-checked by `d(d−1)⋯(d−15) = 0`.
* The range check has degree 16, the AIR's highest, which the rate-1/64
  profile accommodates. Base-4 digits (degree 4) took twice the columns
  until proof system v2.
* Each addition proves four congruences as integer identities,
  `A·B + K·p − C = q·p`:
  * `λ·(x₂ − x₁) ≡ y₂ − y₁`
  * `inv·(x₂ − x₁) ≡ 1`
  * `λ² ≡ x₃ + x₁ + x₂`
  * `λ·(x₁ − x₃) ≡ y₃ + y₁`
* Each identity is checked limb by limb, with a range-checked quotient
  and 31 signed, range-checked carries.
* Every intermediate value stays below 2^40. That is far under the
  Goldilocks modulus, so the field equations are the integer ones.

*Row 0's result.* Both coordinates are proven canonical
(`v + gap = p − 1`, with limb carries), and y's lowest digit is split
into the parity bit plus twice a digit.
* These checks run on the **last row**, which reads row 0 as its next row
  (the trace is cyclic), in mulmod columns that are idle there. Only the
  parity bit has a column of its own. Until proof system v2 they took
  286 columns of their own, used on one row.
* The limb carries need no bit constraints: summed with their weights,
  the limb equations telescope to `v + gap = p − 1` as integers, whatever
  small values the carries take, and the gap's digits make it
  non-negative.

**Doubling is excluded, not assumed away.** Incomplete addition formulas
leave λ free when the two points coincide. A prover who can steer the
accumulator could then forge any result, and adversary A can, because it
computes discrete logs. The `inv` congruence makes every step prove
`x₁ ≢ x₂`, so each step is the true group sum whatever the prover knows.
A test builds the trace of a key whose row-1 step *is* a doubling. The
offset's discrete log is public, so such keys are computable. The test
fills that row with the *correct* tangent-slope doubling, and checks that
it is rejected at exactly that row, in the `inv` identity only.

The flip side is completeness. With the offset fixed, exactly three valid
keys meet an exceptional addition, and the prover refuses them:
* `−s`: the point at infinity on row 1;
* `4 − s`: a doubling on row 1;
* `−2s`: a doubling on row 0, the final `−S`.

Here `s` is the offset's discrete log. Checking every window and both
signs leaves no others: a row's high windows would have to be a multiple
of 16^t, which fails from row 2 up. The PR #7 review derived this, and
it was re-checked independently. Tests force a correct doubling at both
row 1 and row 0, and each is rejected at that row only.

**What the AIR proves about the scalar.** The windows define an integer
`K` in [0, 2^256), and the AIR proves the result is `K·G`. It does not
compare `K` with n.
* A trace for `n + 1`, or for 2^256 − 1, satisfies every constraint,
  giving the key of `K mod n`.
* `0` and `n` need the point at infinity and have no trace.
* Only the prover's input check requires 0 < k < n.

That suffices for ownership: whenever the result is a point, `K mod n` is
a valid private key for it. Tests show both sides: the bypass, and the
refusal. **Before composing with BIP-32,** whose HMAC hashes the 32-byte
private key, the canonical scalar bytes must be constrained wherever they
enter the hash.

**Side channels.** The prover-side secp256k1 arithmetic is not
constant-time. It uses variable-time big integers, branches on scalar
bits, and indexes tables by secret windows. The public `prove` and
`public_key` functions say so. Hardening is a prerequisite before real
wallet keys are used (open problem 10).

**The claim** (`src/stark/claim.rs`) proves "I know a private key `k`
(0 < k < n) such that HASH160 of the compressed encoding of `k·G` is `h`".
This is the claim for compressed-key P2PKH and native P2WPKH outputs.
* One 128-row trace, 1,967 columns: HASH160 (678) next to the secp256k1
  gadget (1,289). Before proof system v2: 3,718 (870 and 2,848).
* On row 0, SHA-256's first nine message words are bound to the encoding's
  33 bytes (the prefix `2 + parity`, then x big-endian) and the first
  padding byte.
* Tests:
  * reference keys against `k256`, including k = 1 and n − 1;
  * out-of-range scalars are refused by the prover, while the AIR alone
    accepts any integer congruent to a key (`n + 1`, 2^256 − 1);
  * thirteen tamperings each break a constraint (slope, accumulator,
    inverse, quotient, carry, table choice, non-digit, start, and on the
    last row the canonical gap, its carry and the rest of y's lowest
    digit, plus parity);
  * HASH160 columns consistent for the *other* prefix byte fail only on
    row 0;
  * the forced-doubling tests above, at rows 1 and 0;
  * proofs bind hash, context, profile, statement (a HASH160-preimage
    proof doesn't verify as a claim) and height.

| Claim proof (release build) | `conjectured-128-r64` (default) | `proven-128` |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~660 KB (was ~1.26 MB) | ~1.12 MB |
| Prove / verify | ~1.7 s / ~26 ms | ~1.7 s / ~27 ms |

*Compared with the HASH160-preimage relation.* Both rest on HASH160's
generic preimage resistance for `h`, but they are not equivalent:
* **The preimage relation** accepts any 33 bytes, including invalid
  prefixes and x-coordinates off the curve. Computing discrete logs gives
  no way to turn such a preimage into a valid key with the same hash.
* **The claim** pins a valid compressed key and a scalar for it. For
  adversary A, knowing a *valid* public key and knowing its scalar are
  interchangeable. So against A the claim adds the key's validity, not
  secrecy beyond the key's own.

While discrete logs remain hard in practice, the claim also protects
against anyone who saw the public key off chain (an xpub on a watch-only
service, a shared PSBT). The same scalar multiplication is required anyway
for the exposed-HD claim.

*Proof size* is ~660 KB (proof system v2; ~1.26 MB in v1). See "Smaller
proofs" below for where the bytes go and what remains.

**P2SH-P2WPKH** (`src/stark/p2sh_p2wpkh.rs`) proves "I know a private key
`k` such that HASH160(`0x00 0x14` ‖ HASH160(compress(k·G))) is `h`": the
output's script hash, over its BIP141 redeem script.

*Layout.* One 128-row trace, 2,685 columns (4,748 in v1):
* the compressed-key claim (1,967);
* 40 link digits (base 16, two per byte);
* a second HASH160 (678), its SHA-256 padding fixed for a 22-byte input.

HASH160 is parameterised by input length, and the key-hash claim is
composable.

*The link.* The inner hash and the outer message sit on different rows:
RIPEMD-160 finishes on row 80, and SHA-256 reads its message on row 0. So
the key hash crosses in link digits that are constant across rows:
* on row 80 they are the inner RIPEMD-160's five output words;
* on row 0 they are bytes 2–21 of the outer message, after `0x00 0x14` and
  before the 0x80 padding byte.

The public values are the script hash.

*Tests:*
* **BIP143's P2SH-P2WPKH example.** Private key → public key → redeem
  script → script hash, through this crate's own arithmetic and through
  the circuit. The vector was fetched from bitcoin/bips and checked to
  chain before use.
* **References** against `k256`, `sha2` and `ripemd`.
* **Honest traces** satisfy every constraint.
* **The link alone binds the hashes, at both ends:**
  * a substituted key hash in the link and the script fails only at the
    row-80 inner check;
  * honest key and link columns with the *script* columns replaced by a
    consistent HASH160 of a different redeem script fail only at the
    row-0 binding.
* **Range checks alone:** a paired edit of one link byte's digits
  (d₀ + 16, d₁ − 1) on every row keeps the byte's value, so the links and
  constancy still hold. It is rejected only by the digit range checks:
  d₀ + 16 on every row, and d₁ − 1 too where d₁ was 0. So one or two
  failures per row; the test derives which from the original digit.
* **Tampering** (a one-row link digit, the version bytes) breaks a
  constraint.
* **Statement binding:** neither direction verifies against the key-hash
  claim. Neither the private key, the public key nor the key hash appears
  in the proof.

| P2SH-P2WPKH proof (release build) | `conjectured-128-r64` (default) | `proven-128` |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~850 KB (was ~1.58 MB) | ~1.43 MB |
| Prove / verify | ~2.2 s / ~33 ms | ~2.2 s / ~34 ms |

**Uncompressed-key P2PKH** (`src/stark/p2pkh_uncompressed.rs`) proves "I
know a private key `k` such that HASH160(`0x04` ‖ x ‖ y) is `h`", where
(x, y) = k·G. It is the last never-exposed format in the table.

*Two SHA-256 blocks.* The 65-byte encoding doesn't fit one block, so the
SHA-256 gadget is now general:
* its starting chaining value is an input (expressions), not fixed
  constants;
* its padding is a parameter: no padding (a full message block), or a
  final block holding the last bytes, the 0x80 marker and the length.

That covers every message length except 56–63 (mod 64): for those, the
marker falls in the penultimate block and the length in an extra last
block. That split padding is not supported, and no claim needs it (the
inputs are 22, 32, 33 and 65 bytes).

*Layout.* One 128-row trace, 2,353 columns (4,296 in v1), side by side:
* block 1 (from the standard IV, no padding);
* block 2 (padding fixed for a 65-byte message);
* 64 constant digits `h1` (base 16);
* RIPEMD-160 with its 64 link digits;
* the secp256k1 gadget.

*The seams.*
* **The chaining value `h1`.** Block 1's output appears on its row 64, but
  block 2 needs it on its row 0 (the starting state) and row 64 (the
  feed-forward). It crosses in digits held constant across rows. Being
  range-checked digits (bits in v1), they also range-check each
  chaining-value word. Without that, a wrong carry bit in block 1's
  feed-forward could hand block 2 a word that isn't 32-bit.
* **The message.** On row 0, block 1's sixteen message words are bound to
  `0x04 ‖ x ‖ y[0..31]` from the scalar multiplication's canonical
  coordinates. Block 2's first word is bound to `y[31]` and the 0x80
  padding byte.

*Tests:*
* **Private key 1:** uncompressed-P2PKH hash `91b24bf9…28a5` (address
  `1EHNa6Q4…`), checked from G's published coordinates with hashlib before
  use.
* **References** against `k256`, `sha2` and `ripemd`; honest traces
  including k = n − 1.
* **Each seam isolated:**
  * a block 2 that is consistent but starts from a different chaining
    value fails only at row 64;
  * the hash columns of another key's trace fail only at the row-0 link;
  * a paired digit edit on `h1`, or on the RIPEMD-160 link, fails only the
    range checks.
* **Binding:** in both directions against the compressed-key claim, plus
  hash, context, profile and height.

| Uncompressed-key P2PKH proof (release build) | `conjectured-128-r64` (default) | `proven-128` |
|---|---|---|
| Plonky3 estimator: conjectured / proven | 128 / 65 bits | 128 / 128 bits |
| Proof size | ~763 KB (was ~1.44 MB) | ~1.29 MB |
| Prove / verify | ~2.0 s / ~29 ms | ~2.0 s / ~31 ms |

With this, every format in the never-exposed rows has a claim:
compressed-key P2PKH, native P2WPKH, P2SH-P2WPKH and uncompressed-key
P2PKH. `snapshot::classify` decides which of a key's outputs are still
unexposed.

### Claims in consensus **[built]**

Consensus rules version 3; database format 3.

**The snapshot.** `Params::snapshot_root` commits to a Merkle tree (the
block Merkle construction, with domain-separated leaves) of
`SnapshotEntry { outpoint, kind, hash, value }`.
* The kind is the **script template**: P2PKH (`76 a9 14 <20> 88 ac`),
  P2WPKH (`00 14 <20>`) or P2SH (`a9 14 <20> 87`), parsed from the raw
  `scriptPubKey` by `SnapshotOutput::from_script`. A P2PKH script doesn't
  show whether its hash is of a compressed or an uncompressed key, so the
  snapshot doesn't claim to know.
* `snapshot::build_snapshot` builds it from `(BTC outpoint, script,
  value)` triples and every revealed public key. It keeps only
  *unexposed* outputs (`classify`), so membership is eligibility. It
  rejects a repeated outpoint, and sorts by outpoint, so the root
  doesn't depend on input order.
* An entry's **nullifier** is a tagged hash of its BTC outpoint alone. Two
  outputs with the same script and value (a reused address paid the same
  amount twice) are two entries, each claimable once.
* `None` (mainnet, until a snapshot is fixed) disables claims.
* `Params::max_claim_proof_bytes` (1 MiB) caps a proof.
* Both parameters are part of the consensus digest, and so of the network
  ID the handshake checks (§5).

**Claim transactions** (`tx.rs`, version 2) have no inputs and one
`Claim { entry, variant, path, proof }`.
* The **variant** is the statement the claimer proves:
  `CompressedKey` (P2PKH or P2WPKH), `UncompressedKey` (P2PKH) or
  `NestedP2wpkh` (P2SH). The claimer picks the P2PKH encoding; a proof
  for the wrong one proves a different hash and fails.
* The entry and variant are part of the txid. The inclusion path and the
  STARK proof are witness data, like signatures.
* The proof's context is `claim_context` = `H(chain_id ‖ snapshot_root ‖
  txid)`. So it commits to the snapshot, the entry, **every output and
  the lock time**: a relay or miner can't redirect the outputs or raise
  the fee without invalidating the proof, nor carry it to another network
  or to another snapshot that happens to contain the same entry.
* The fee is the entry's value minus the outputs, so a claimer needs no
  BQP up front.
* `claims::build_claim_tx` builds one. `claims::verify_claim_proof`
  dispatches by variant: `CompressedKey` to `stark::claim`,
  `NestedP2wpkh` to `stark::p2sh_p2wpkh`, and `UncompressedKey` to
  `stark::p2pkh_uncompressed`.

**Validation** (`chain.rs`). A claim must meet all of these, cheapest
first:
* claims are enabled;
* version 2, with a claim, no inputs, and a variant that fits the entry's
  kind (`MalformedClaim` otherwise);
* the proof is under the size cap;
* the entry's inclusion path checks against the root
  (`BadSnapshotProof`);
* the entry is not already claimed (`AlreadyClaimed`), nor claimed twice
  in one block (`DuplicateClaim`);
* the proof **decodes** (canonically), else `BadClaimProof` before any
  verification work is queued;
* the proof verifies for the variant, the entry's hash and the context
  (`BadClaimProof`).

Proofs are verified by a bounded pool of workers (one per available core,
each taking a slice of the block's claims), never one thread per claim.
They are cached by context and proof, like signatures, so a mempool claim
isn't re-verified when mined.

**The claimed set** is held in memory and persisted in the `nullifiers`
redb table, which also holds used one-time leaves (§2). Connecting a
block records each nullifier with an undo op (`UndoOp::Nullified`), so a
**reorg un-claims** the entry and the claim can be mined again.

**Mempool, miner and network.** Two pooled claims of one entry conflict
(first-seen), and a pooled claim is dropped once its entry is claimed on
chain. The miner counts claim values in fees, and caps its coinbase at
`MAX_MONEY`, so even a claim of a `MAX_MONEY` entry paying one base unit
gives a valid template. A peer that relays a claim whose proof fails, or
whose entry isn't in the snapshot, is **banned** like one relaying a
forged signature. Since peers on another snapshot can't complete the
handshake, neither can be an honest race, and each costs a verification.

*Tests* (`tests/claims.rs`, `tests/snapshot.rs`, plus P2P tests):
* outputs parse from raw scripts; the builder leaves out a revealed key's
  outputs (both parities, SEC1 or x-only), rejects a repeated outpoint, and gives an order-independent
  root;
* claim transactions round-trip, and the txid excludes proof and path but
  includes the variant;
* a claim is accepted, conflicts in the pool, is mined (the coinbase
  collects its fee), produces spendable outputs, and can't be repeated in
  the pool, in a later block, or twice in one block;
* twin outputs (same script and value) are claimed separately;
* **front-running:** redirecting an output, raising the fee, adding an
  output, replaying on another network, or moving the claim to another
  snapshot containing the same entry all fail the proof;
* an inflated value, a changed kind, a broken path, a variant that doesn't
  fit the kind, the wrong P2PKH encoding, another entry's proof, garbage,
  overpaying, wrong shapes, the size cap and claims-disabled are each
  rejected;
* a claim with an undecodable proof fails its block before any proof is
  verified, even a valid claim ahead of it (`Chain::claim_verification_stats`
  counts the work), and leaves tip, UTXOs and claimed set unchanged;
* a block of 64 claims with real proofs for other statements is verified
  by at most one worker per core, each stopping at its first failure;
* valid claims followed by one whose proof decodes but doesn't verify:
  the block fails and everything is rolled back (outputs, claimed set),
  in memory and on disk, and the valid claims are mined afterwards;
* a `MAX_MONEY` claim mined through the mempool and the template;
* a reorg un-claims, and the claim is mined again on the new branch;
* the claimed set survives a restart (`DiskStore`);
* **all four output shapes are claimed in one block**;
* relaying an invalid claim gets the peer banned (and the test fails
  without that rule); nodes with different snapshot roots don't connect;
* a repeated `GetTxs` ID is answered once, a peer that never reads holds
  at most its byte budget and is dropped, and a peer that reads is served
  beyond its budget.

**Open, for a real snapshot [decision]:**
* fixing mainnet's `snapshot_root` (from a chosen BTC block, through
  `build_snapshot`);
* the BTC→BQP value mapping and how snapshot value relates to the mined
  supply (`MAX_MONEY` only bounds each claim);
* the exposed-key policy below.

### Smaller proofs: proof system v2 **[built]**

**Where the bytes go.** Measured on a v1 compressed-key claim
(1,257,433 bytes, 3,718 columns): 864 KB were the 29 query
openings of the trace rows, 297 KB its out-of-domain values at two
points, and under 100 KB everything else (quotient, FRI layers, Merkle
paths). So a proof costs about `8·queries + 80` bytes per trace column,
and only fewer or cheaper columns make it much smaller.

**What v2 changes** (each step measured, every claim AIR still at 128
conjectured bits by Plonky3's estimator):

| Step | Compressed-key claim |
|---|---|
| v1: rate 1/16, 29 queries, 3,718 columns | 1,257 KB |
| Rate 1/64, 19 queries, 16 bits of grinding | 944 KB |
| secp256k1 digits base 16 (degree-16 range checks) instead of base 4 | 643 KB (with the canonicity move) |
| Row-0 canonicity checks moved into idle mulmod columns of the last row | (included above) |
| HASH160 link (and the other links) as base-16 digits instead of bits | 598 KB, 1,967 columns |
| 22 queries and no grinding, so 128 bits hold at half grinding credit (PR #11 review) | **660 KB** |

* P2SH-P2WPKH: 1.58 MB → 850 KB; uncompressed-key P2PKH: 1.44 MB →
  763 KB. Proving takes about 2–2.5 s (from about 1 s); verification is
  unchanged at about 30 ms.
* `Params::max_claim_proof_bytes` drops from 2 MiB to 1 MiB, about 19%
  above the largest proof.
* **`proven-128` needs a larger limit.** Its claim proofs are 1.12–1.43 MB,
  all over 1 MiB, so switching profiles alone would have every claim
  refused as too large before verification. Adopting it means raising
  the limit (to at least 1.5 MiB) in the same activation. A test takes a
  `proven-128` proof of each circuit through admission: too large under
  the 1 MiB limit, and still refused under a raised one, since consensus
  verifies under the default profile only.
* Each new range check has a test that isolates it (a value-preserving
  digit edit that only the range check rejects), and fails without it.

**Versioning.** The proof format is consensus-visible: the verifier
checks openings against the AIR's shape, so a v1 proof fails under v2
even when both fit the size ceiling. v2 is marked in the transcript
(`PROOF_SYSTEM_VERSION` = `BQPCoin/stark/v2`, ahead of the profile name
`conjectured-128-r64` and the statement), and `CONSENSUS_RULES_VERSION`
goes to 4, so nodes on v1 and v2 refuse each other's databases and
handshakes. Tests isolate each tag: a profile identical but for its name,
and a proof built with every input the same but the version tag set back
to `BQPCoin/stark/v1`, are both refused. v2 **replaces** v1 rather than activating at a height: no
network ever enabled claims (mainnet's snapshot root is `None`), so no
block holds a v1 claim. **Once a snapshot is active, any further change
must instead activate at a height and keep the old verifier for
historical blocks.**

**What remains.** The hash gadgets (SHA-256 322 columns, RIPEMD-160 292)
are now about a third of a claim, nearly all bits their boolean functions
need. Further cuts mean a different proof architecture:
* LogUp lookups (`p3-lookup` with `p3-batch-stark`, which supports zero
  knowledge) for 16-bit range checks and byte-wise boolean tables. Each
  lookup costs a base column plus a share of an extension-field
  auxiliary column (five base columns in openings), so the saving on the
  remaining digit columns is about 2× at best, more if the hashes move
  to byte tables;
* taller, narrower traces: one mulmod per row instead of four per
  addition, at four times the rows.

Either is a new proof system version, with the activation rule above.

**Deferred: the exposed-HD claim.** Direct key-possession proofs cover only
keys that were never revealed. For a revealed key, adversary A knows `k`,
so proving knowledge of `k` proves nothing. Those outputs (the P2PK,
reused, P2TR and revealed-key rows of the table above) can only be claimed
by proving a hardened BIP-32 derivation from a secret parent, which means
HMAC-SHA512 in the circuit. That circuit must also constrain the canonical
private-key bytes it hashes, since the scalar gadget alone accepts `K + n`.
It is not scheduled. Until it is, revealed-key outputs have no claim
path. That is a policy outcome for the snapshot **[decision]**.

[2025/2010]: https://eprint.iacr.org/2025/2010
[Don–Fehr–Majenz, arXiv:2003.05207]: https://arxiv.org/abs/2003.05207

## 7. Parameters, v0.1

| Subsystem | Primitive | Key / witness | Signature / proof / ciphertext | Assumption | Status |
|---|---|---|---|---|---|
| L1 signatures | SLH-DSA-SHAKE-256s / 192s (128s pending decision) | 64 / 48 B pk | 29,792 / 16,224 B | Hash only | built |
| Hashes and commitments | SHAKE256-512, domain-separated | — | 64 B | Hash only | built |
| PoW | SeqMem-SHAKE, M = R = 2^17 | 8 MiB scratchpad | 64 B digest | Hash only | built |
| BTC claims | ZK FRI-STARK (Plonky3, hiding FRI), Keccak-f / SHAKE256 | BIP-39 seed or *k* | ~660 KB (compressed-key P2PKH / P2WPKH), ~850 KB (P2SH-P2WPKH), ~763 KB (uncompressed-key P2PKH) | Hash only | claims for every never-exposed format built and enforced by consensus (claim transactions, snapshot root, claimed set); proof system v2 roughly halves proof sizes |
| P2P ephemeral KEM | FrodoKEM-976-SHAKE ⊕ HQC-192 | 20.1 KB | 24.8 KB | Plain LWE ∨ QC syndrome decoding | built |
| P2P identity | SLH-DSA-SHAKE-192s | 48 B | 16,224 B per handshake | Hash only | built |
| P2P records | ChaCha20-Poly1305 | 2 × 32 B keys | +16 B per record | Symmetric | built |

## 8. Open problems

1. **Exposed raw keys** have no cryptographic claim path (§6).
2. **Zero knowledge and soundness of the claim prover** (§6):
   * Plonky3's hiding FRI is used and enforced, but it has not been
     independently reviewed.
   * The default profile meets 128 bits by the conjectured estimate only.
     The tested `proven-128` profile is a candidate default.
   * An end-to-end soundness bound for multi-round Fiat–Shamir against a
     quantum adversary is open.
3. **Signature aggregation** for throughput (§3): measured, and not
   viable as a block-wide uni-STARK over SLH-DSA (hundreds of GB of
   prover memory to break even). Throughput via signature size instead.
4. **Constant-time FO transforms** for the KEMs with decryption failures (§5).
5. **Concrete quantum resource estimates** for reversible Keccak and QRAM
   (§4): estimated from published figures (`bqpcoin pow-quantum`), and
   M = R = 2^17 kept provisionally. Still open: a block-race model
   (competing arrivals, measurement timing, restarts) to turn fixed-window
   probabilities into a share of blocks; tighter reversible-Keccak
   circuits than the 2016 estimate; and fault-tolerant swap-network costs
   from a full layout rather than a gate-count floor.
6. **PoW verification cost vs. memory-hardness:** a light-verification mode
   would allow GiB-scale scratchpads (§4).
7. **Further eclipse resistance** (§5b): mainnet seed entries (at launch), Tor and I2P
   addresses, and protecting outbound slots against stale-tip peers.
8. **Storage scaling.** The UTXO set and block index are held fully in
   memory and loaded at start-up (§5a): at a million UTXOs the open chain
   holds about 531 MiB, 306 MiB of it the UTXO set and index, and restarts
   in about a second (§5a, "At scale"). Well beyond that, the UTXO set should
   move to an on-disk table with an in-memory cache. Block pruning is also
   not yet supported.
9. **Independent review of the KEM crates,** including constant-time
   testing (§5).
10. **Side-channel hardening of the claim prover** (§6). Its secp256k1
    arithmetic uses variable-time big integers, branches on scalar bits
    and indexes tables by secret windows. It must be constant-time before
    real wallet keys are used.
