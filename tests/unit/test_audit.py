"""
Unit tests for append-only hash-chained AuditStore (C7).
Verifies:
- Monotonic record sequencing per session
- Cryptographic hash chaining using RFC 8785 canonical JSON and SHA-256 (INV-09)
- Chain integrity verification and detection of tampering
- Multi-session isolation
"""

from firewall.audit.store import AuditStore


def test_audit_store_append_and_verify():
    store = AuditStore()
    session_id = "sess_audit_01"

    r1 = store.append(session_id, "ACTION_RECEIVED", {"tool": "test", "seq": 1})
    r2 = store.append(session_id, "DECISION", {"decision": "ALLOW", "reasons": ["PERMIT"]})
    r3 = store.append(session_id, "EXECUTION", {"status": "SUCCESS"})

    assert r1.seq == 1
    assert r2.seq == 2
    assert r3.seq == 3

    assert r2.prev_hash == r1.hash
    assert r3.prev_hash == r2.hash

    # Verify chain continuity
    assert store.verify_chain(session_id) is True


def test_audit_tamper_detection():
    store = AuditStore()
    session_id = "sess_audit_02"

    store.append(session_id, "DECISION", {"decision": "DENY", "reason": "PROHIBIT"})
    store.append(session_id, "ACTION_DENIED", {"tool": "bad_tool"})

    assert store.verify_chain(session_id) is True

    # Tamper with an audit record's payload
    records = store.get_records(session_id)
    records[0].payload["decision"] = "FORGED_ALLOW"

    # Verification must detect tampering
    assert store.verify_chain(session_id) is False


def test_audit_session_isolation():
    store = AuditStore()

    store.append("sess_A", "DECISION", {"val": "A1"})
    store.append("sess_B", "DECISION", {"val": "B1"})
    store.append("sess_A", "DECISION", {"val": "A2"})

    records_a = store.get_records("sess_A")
    records_b = store.get_records("sess_B")

    assert len(records_a) == 2
    assert len(records_b) == 1
    assert records_a[0].seq == 1
    assert records_a[1].seq == 2
    assert records_b[0].seq == 1

    assert store.verify_chain("sess_A") is True
    assert store.verify_chain("sess_B") is True

def test_audit_metadata_tampering_detected():
    """SEC-04: Modifying type, seq, session_id, or mono_ns must invalidate verify_chain."""
    base_records = [
        ("DECISION", {"decision": "DENY"}),
        ("ACTION_DENIED", {"tool": "execute_export"}),
    ]

    # 1. Tamper with record type
    store_type = AuditStore()
    for rtype, payload in base_records:
        store_type.append("sess_meta", rtype, payload)
    store_type._records[0].type = "POLICY_PERMIT"
    assert store_type.verify_chain("sess_meta") is False

    # 2. Tamper with record seq
    store_seq = AuditStore()
    for rtype, payload in base_records:
        store_seq.append("sess_meta", rtype, payload)
    store_seq._records[1].seq = 99
    assert store_seq.verify_chain("sess_meta") is False

    # 3. Tamper with mono_ns
    store_mono = AuditStore()
    for rtype, payload in base_records:
        store_mono.append("sess_meta", rtype, payload)
    store_mono._records[0].mono_ns += 1
    assert store_mono.verify_chain("sess_meta") is False

    # 4. Tamper with session_id (injecting record from another session)
    store_sess = AuditStore()
    store_sess.append("sess_other", "DECISION", {"decision": "ALLOW"})
    store_sess._records[0].session_id = "sess_meta"
    assert store_sess.verify_chain("sess_meta") is False


def test_audit_deletion_and_reordering_detected():
    """SEC-04: Deleting or reordering records in a session must be detected."""
    store = AuditStore()
    store.append("sess_seq", "ACTION_RECEIVED", {"step": 1}, mono_ns=100)
    store.append("sess_seq", "DECISION", {"step": 2}, mono_ns=200)
    store.append("sess_seq", "EXECUTION", {"step": 3}, mono_ns=300)
    assert store.verify_chain("sess_seq") is True

    # Delete middle record -> seq gap + prev_hash break
    deleted_store = AuditStore()
    deleted_store._records = [store._records[0], store._records[2]]
    assert deleted_store.verify_chain("sess_seq") is False

    # Reorder records -> seq & prev_hash break
    reordered_store = AuditStore()
    reordered_store._records = [store._records[1], store._records[0], store._records[2]]
    assert reordered_store.verify_chain("sess_seq") is False
