#!/usr/bin/env python3
"""Generate testdata/v1/task/probe_commitment_v1.json.

An implementation of the probe commitment (TRUEOPEN_PROBE_LEAF_V2, TRUEOPEN_PROBE_NODE_V1, the probe
tree, the blinded empty root and TRUEOPEN_PROBE_BATCH_SET_V1) written with the Python standard library
only, independent of the Go code of wire, node and nexus. tools/verify-fixtures runs it and requires
its output to equal the published file byte for byte.

Usage: python3 tools/probe-vectors/gen_probe_commitment_v1.py <output.json>
"""
import hashlib, json, struct, sys
H=lambda b: hashlib.sha256(b).digest()
def u64(x): return struct.pack('>Q',x)
def u32(x): return struct.pack('>I',x)
def frame(*parts): return b''.join(u64(len(p))+p for p in parts)
def hfields(domain,*fields): 
    pre=frame(domain.encode(),*fields); return pre, H(pre)
CHAIN="trueopen-wire-vectors-1"
WORKER="trueopen1rfjz7r3u8t65teavh5utquj3kwvsj983p3jclz"
MODEL=H(b"trueopen wire test vector: probe model")
def seed(s): return H(("trueopen wire test vector: probe "+s).encode())
LEAF="TRUEOPEN_PROBE_LEAF_V2"; NODE="TRUEOPEN_PROBE_NODE_V1"; SET="TRUEOPEN_PROBE_BATCH_SET_V1"
def leafvec(name,salt,inp,kind,worker=WORKER,model=MODEL,chain=CHAIN):
    pre,d=hfields(LEAF,chain.encode(),salt,inp,worker.encode(),model,u32(kind))
    return {"name":name,"domain":LEAF,"framing":"H_FIELDS_V1","fields":[
        {"name":"chain_id","type":"string","utf8":chain},
        {"name":"probe_salt","type":"bytes","hex":salt.hex()},
        {"name":"input_hash","type":"bytes","hex":inp.hex()},
        {"name":"target_worker","type":"string","utf8":worker},
        {"name":"model_id","type":"bytes","hex":model.hex()},
        {"name":"probe_kind","type":"enum","value":kind}],
        "preimage_hex":pre.hex(),"digest_hex":d.hex()}, d
def node(a,b):
    lo,hi=(a,b) if a<=b else (b,a)
    pre,d=hfields(NODE,lo,hi); return pre,d
def nodevec(name,a,b):
    lo,hi=(a,b) if a<=b else (b,a)
    pre,d=node(a,b)
    return {"name":name,"domain":NODE,"framing":"H_FIELDS_V1","fields":[
        {"name":"lower_child","type":"bytes","hex":lo.hex()},
        {"name":"upper_child","type":"bytes","hex":hi.hex()}],
        "preimage_hex":pre.hex(),"digest_hex":d.hex()}
def tree(leaves):
    # levels: pair adjacent nodes left to right; an unpaired last node is promoted unchanged
    levels=[list(leaves)]
    while len(levels[-1])>1:
        cur=levels[-1]; nxt=[]
        for i in range(0,len(cur),2):
            if i+1<len(cur): nxt.append(node(cur[i],cur[i+1])[1])
            else: nxt.append(cur[i])
        levels.append(nxt)
    root=levels[-1][0]
    proofs=[]
    for idx in range(len(leaves)):
        path=[]; i=idx
        for lvl in levels[:-1]:
            sib=i^1
            if sib<len(lvl): path.append(lvl[sib].hex())
            i//=2
        proofs.append(path)
    return root, proofs
leaves=[]; vecs=[]
kinds=[2,4,3,1,2]
for i,k in enumerate(kinds):
    v,d=leafvec("probe_leaf_%d_kind_%d"%(i,k),seed("salt %d"%i),seed("input %d"%i),k)
    vecs.append(v); leaves.append(d)
nv=[nodevec("probe_node_leaf0_leaf1",leaves[0],leaves[1]), nodevec("probe_node_swapped_children_same_digest",leaves[1],leaves[0])]
root,proofs=tree(leaves)
# fold check
def fold(leaf,path):
    n=leaf
    for s in path: n=node(n,bytes.fromhex(s))[1]
    return n
for i,l in enumerate(leaves): assert fold(l,proofs[i])==root
nonce=seed("blinding nonce")
slot=1234567
empty=H(b"TRUEOPEN_EMPTY_PROBE_ROOT_V1"+CHAIN.encode()+u64(slot)+nonce)
# batch set over leaves[0], leaves[4] (both GRAY_REVIEW of the same worker/model) in dispatch order
batch_leaves=[leaves[0],leaves[4]]
broot,bproofs=tree(batch_leaves)
pre,sd=hfields(SET,CHAIN.encode(),WORKER.encode(),MODEL,u32(2),u64(7),u32(len(batch_leaves)),broot)
setvec={"name":"probe_batch_set_gray_review","domain":SET,"framing":"H_FIELDS_V1","fields":[
 {"name":"chain_id","type":"string","utf8":CHAIN},
 {"name":"worker","type":"string","utf8":WORKER},
 {"name":"model_id","type":"bytes","hex":MODEL.hex()},
 {"name":"probe_kind","type":"enum","value":2},
 {"name":"batch_ref","type":"uint64","value":7},
 {"name":"declared_total","type":"uint32","value":len(batch_leaves)},
 {"name":"merkle_root","type":"bytes","hex":broot.hex()}],
 "preimage_hex":pre.hex(),"digest_hex":sd.hex()}
doc={
 "schema":"trueopen-probe-commitment-v1",
 "contract_section":"Public wire domains TRUEOPEN_PROBE_LEAF_V2, TRUEOPEN_PROBE_NODE_V1 and TRUEOPEN_PROBE_BATCH_SET_V1",
 "notes":[
  "A probe leaf is H_FIELDS_V1(TRUEOPEN_PROBE_LEAF_V2, chain_id, probe_salt, input_hash, target_worker, model_id, uint32_be(probe_kind)). target_worker is the UTF-8 bytes of the Worker's bech32 operator address, not the decoded raw20 address. probe_kind is the ProbeKindV1 number.",
  "A probe tree node is H_FIELDS_V1(TRUEOPEN_PROBE_NODE_V1, min(a, b), max(a, b)) with the two Hash32 children ordered as raw bytes, so a Merkle path is a plain list of sibling hashes with no left/right bits. The Task Keeper folds a leaf up its path with that node and compares the result with the committed root.",
  "probe_tree shows the tree the Task Builder builds: leaves in the order given, adjacent nodes paired left to right on every level, an unpaired last node promoted unchanged. Any tree shape verifies, since the chain only folds paths; this one is what the Builder is expected to use. proofs_hex[i] is the path of leaf i.",
  "empty_root is the blinded root a Task Builder commits for a slot with no probe: SHA-256(ascii('TRUEOPEN_EMPTY_PROBE_ROOT_V1') || ascii(chain_id) || uint64_be(slot_height) || blinding_nonce), a plain concatenation, not a framed digest. The chain stores it like any other root.",
  "leaf_set_root of MsgDeclareProbeBatch is H_FIELDS_V1(TRUEOPEN_PROBE_BATCH_SET_V1, chain_id, worker, model_id, uint32_be(probe_kind), uint64_be(batch_ref), uint32_be(declared_total), merkle_root) where merkle_root is the probe tree (same node and shape) over the batch's leaves in dispatch order and worker is the UTF-8 bech32 operator address. The chain stores it and does not open it.",
  "All salts, input hashes and the model id are SHA-256 of the UTF-8 strings 'trueopen wire test vector: probe <label>'."
 ],
 "vectors": vecs+nv+[setvec],
 "probe_tree":{"name":"probe_tree_five_leaves","leaf_digests_hex":[l.hex() for l in leaves],"probe_root_hex":root.hex(),"proofs_hex":proofs},
 "batch_tree":{"name":"probe_batch_tree_two_leaves","leaf_digests_hex":[l.hex() for l in batch_leaves],"probe_root_hex":broot.hex(),"proofs_hex":bproofs},
 "empty_root":{"name":"probe_empty_root","chain_id":CHAIN,"slot_height":slot,"blinding_nonce_hex":nonce.hex(),"expected_hex":empty.hex()}
}
json.dump(doc,open(sys.argv[1],'w'),indent=2)
open(sys.argv[1],'a').write("\n")
