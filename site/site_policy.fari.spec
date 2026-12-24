generator thm_gen
    kind int_range
    output Int64
    min_int 0
    max_int 8
end

property theme_toggle_involution
    forall s: Int64 from thm_gen
    invariant theme_involution(s)
    max_cases 8
    shrink_max_steps 2
end

scenario vestigium_site_boundaries
    entry theme_involution
    seed 42
    event at 0ms call 0
    assert ok vestigium_site_boundaries_ok() == true "digest check, folio label, and theme toggle match"
end
