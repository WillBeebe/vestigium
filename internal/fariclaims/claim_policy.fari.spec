generator valid_ids
    kind utf8
    output Utf8
    min_len 1
    max_len 24
end

property valid_author_trimmed_nonempty
    forall raw: Utf8 from valid_ids
    invariant author_trim_invariant(raw) == true
    max_cases 24
    shrink_max_steps 8
end

scenario claims_policy_checks
    entry claim_id_ok
    seed 42
    event at 0ms call "claim-1"
    assert good_id claim_id_ok("svc-a/artifact") == true
    assert bad_id_dash claim_id_ok("-bad") == false
    assert good_sha sha256_lower_norm_ok() == true
    assert opt_sha_empty sha256_ok("   ", true) == true
    assert bad_sha sha256_ok("deadbeef", false) == false
    assert conf_ok confidence_presets_ok() == true
    assert verdict_prefix verdict_and_prefix_ok() == true
    assert good_rel_path capsule_rel_path_ok("verdict/comparison.json") == true
    assert bad_rel_path capsule_rel_path_ok("../secret") == false
    assert good_utc canonical_utc_ok("2030-01-01T00:00:00.5Z") == true
    assert bad_utc_zero canonical_utc_ok("2030-01-01T00:00:00.500Z") == false
end
