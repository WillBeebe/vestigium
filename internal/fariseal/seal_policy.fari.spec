scenario seal_policy_checks
    entry faris_framing_smoke_ok
    seed 42
    event at 0ms call
    assert framing faris_framing_smoke_ok() == true
    assert good_utc is_canonical_utc("2030-01-01T00:00:00.5Z") == true
    assert bad_utc is_canonical_utc("2030-01-01T00:00:00.500Z") == false
    assert good_id is_valid_nex_id("abc-123") == true
    assert bad_kind is_valid_nex_packet_kind("unknown") == false
end
