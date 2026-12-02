from artex_radar_glue.targeting import (_rule_to_row, build_scoped_goal,
                                        excl_under_root, program_scope_rows,
                                        root_scope_row, scope_summary)


def test_rule_to_row():
    assert _rule_to_row("suffix", "dbt.com") == ("root_domain", "dbt.com")
    assert _rule_to_row("glob", "*.dbt.com") == ("root_domain", "dbt.com")
    assert _rule_to_row("exact", "app.dbt.com") == ("subdomain", "app.dbt.com")
    assert _rule_to_row("suffix", "10.0.0.0/8") == ("cidr", "10.0.0.0/8")
    assert _rule_to_row("exact", "1.2.3.4") == ("ip", "1.2.3.4")
    assert _rule_to_row("suffix", "") is None


def test_root_scope_row_uses_matched_rule():
    hit = {"host": "semantic-layer.dev-tim.dev.dbt.com",
           "type": "wildcard_namespace",
           "matched_rule": {"kind": "suffix", "pattern": "dbt.com"}}
    assert root_scope_row(hit) == ("root_domain", "dbt.com")


def test_root_scope_row_fallback_to_host():
    hit = {"host": "api.acme.com", "type": "host"}  # no matched_rule
    assert root_scope_row(hit) == ("subdomain", "api.acme.com")


def test_program_scope_rows_dedup():
    rules = [{"kind": "exact", "pattern": "fivetran.com"},
             {"kind": "suffix", "pattern": "getdbt.com"},
             {"kind": "glob", "pattern": "*.getdbt.com"}]  # collapses with the suffix
    rows = program_scope_rows(rules)
    assert ("subdomain", "fivetran.com") in rows
    assert ("root_domain", "getdbt.com") in rows
    assert len(rows) == 2


def test_scope_summary():
    assert scope_summary([("root_domain", "dbt.com"),
                          ("subdomain", "app.x.com")]) == "*.dbt.com, app.x.com"


def test_excl_under_root():
    assert excl_under_root("admin.dbt.com", "dbt.com")
    assert excl_under_root("dbt.com", "dbt.com")
    assert not excl_under_root("shop.fivetran.com", "dbt.com")


def test_build_scoped_goal():
    hit = {"host": "semantic-layer.dev-tim.dev.dbt.com"}
    g = build_scoped_goal(hit, "Fivetran", [("root_domain", "dbt.com")],
                          ["admin.dbt.com"])
    assert len(g) >= 80
    assert "https://semantic-layer.dev-tim.dev.dbt.com/" in g
    assert "*.dbt.com" in g          # scope summary present
    assert "admin.dbt.com" in g      # exclusion listed
    assert "outside this scope" in g
