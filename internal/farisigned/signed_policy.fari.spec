scenario signed_policy_checks
    entry signed_policy_smoke_ok
    seed 42
    event at 0ms call
    assert smoke signed_policy_smoke_ok() == true
end
