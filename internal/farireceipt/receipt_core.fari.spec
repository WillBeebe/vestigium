scenario receipt_core_checks
    entry receipt_smoke_ok
    seed 42
    event at 0ms call
    assert smoke receipt_smoke_ok() == true
end
