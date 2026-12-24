scenario graph_core_checks
    entry self_cycle_rejected_ok
    seed 42
    event at 0ms call
    assert self_cycle self_cycle_rejected_ok() == true
    assert add_revise_repro add_and_revise_propagation_ok() == true
    assert cap_delta_utf8 cap_and_delta_utf8_ok() == true
end
