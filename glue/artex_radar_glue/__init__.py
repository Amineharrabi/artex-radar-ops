"""artex_radar_glue — human-gated bridge from Bounty Radar to ARTEX.

Flow:  Radar (/api/v1/hits)  ->  poller  ->  local pending queue (SQLite)
       ->  operator approves via CLI  ->  dispatcher  ->  ARTEX task (scoped, Kimi-backed)

Nothing is ever auto-dispatched to ARTEX. A new host becomes a *pending* row;
only an explicit `glue approve <id>` turns it into a scoped ARTEX task. This is
deliberate: Bounty Radar exposes no "automated-testing-permitted" signal, so the
decision of whether a tool may touch a host is always a human one.
"""

__version__ = "0.1.0"
