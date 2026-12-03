"""HTTP routes, one blueprint per area:

    auth        accounts and sessions                 (browser)
    projects    projects, scan results, audit log     (browser)
    agent_mode  domains, agent keys, scan jobs        (browser)
    machine     results upload, job polling           (scanner and agent, bearer token)
    demo        one-time login, simulated DNS         (demo mode only)
"""
