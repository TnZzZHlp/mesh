# Controller Backup, Restore & Revision Safety (v0.1)

## What to Back Up
1. SQLite control database (`control.db`) using SQLite online backup (`sqlite3 control.db ".backup control.db.bak"`).
2. Record the latest `revision` from `SELECT network_uuid, revision FROM networks;`.

## Why Monotonic Revision Matters
Every member verifies `SignedSnapshot.revision >= max_revision_seen` and rejects any rollback or conflicting payload for the same revision. Restoring an older backup without bumping `revision` will cause existing members to reject snapshots.

## Safe Recovery Procedure
1. **Stop** any running controller instance (`systemctl stop mesh-controller`) — never run two controllers writing to the same network simultaneously.
2. Restore `control.db` from backup.
3. Verify the highest revision seen by active nodes (`mesh peer list` / admin JSON `revision` field).
4. Bump `networks.revision` strictly above the highest seen revision before starting the controller:
   ```sql
   UPDATE networks SET revision = <highest_seen_revision + 10> WHERE network_uuid = '<uuid>';
   ```
5. Start the controller and verify active nodes accept the new snapshot cleanly.
