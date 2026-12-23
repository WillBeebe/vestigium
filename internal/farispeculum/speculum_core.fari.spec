scenario speculum_core_checks
    entry speculum_plan_smoke_ok
    seed 42
    event at 0ms call
    assert smoke speculum_plan_smoke_ok() == true
end
