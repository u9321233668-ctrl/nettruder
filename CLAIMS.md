# Claim ledger

Every push that changes the program carries a claim, the probe that checks it,
and the thing it does not prove. The entry is written before the push and
committed with the change by `tools\push-claim.ps1`.

**What this ledger is:**

- a record of what the author says a change makes true;
- a pointer to a command or a step a reader can repeat;
- an explicit statement of what the change leaves unproven.

**What it is not:**

- independent verification. A green check means the three fields exist, match
  this file, and contain no known overclaim pattern. It does not mean the claim
  is correct;
- a security rating, a coverage number, or a clean bill of health for the host
  NetTruder runs on;
- a complete history. Commits before 2026-12-08 predate this ledger and are not
  scored either way. The two backfilled entries below are labelled
  retrospective: they were written from the diff after the push, not before it.

Do not confuse this with the CLAIM CHECK view in the console (README section
17). That view scores wording in text you paste. This file is about the claims
this repository's own commits make.

---

## 2026-12-08 - retrospective - 4b206ed - Call the monitor a monitor and the block a block

- **Commit:** `4b206ed`
- **Claim:** The console labels its monitoring module HOST MONITOR and its firewall action BLOCK / containment, so the interface no longer presents a sampled host sensor as an intrusion-prevention system.
- **Probe:** Open `NetTruder.hta` and read the module list and the action button; `git show 4b206ed --stat` lists the files changed.
- **Does not prove:** That any rule, threshold, poll interval or detection changed. It is a naming and documentation change; the sampling limits and blind spots described in `README.md` Limits are unchanged.
- **Note:** retrospective, written after the push.

## 2026-12-08 - retrospective - e3159fa - Start the agent from the launcher when the spawn is known blocked

- **Commit:** `e3159fa`
- **Claim:** On a host with a recorded launch refusal, `Launch.cmd` and `Launch-Elevated.cmd` start the visible user-space agent window before opening the console, so the console's request can execute without the operator opening a second file by hand.
- **Probe:** manual: on a host where `%LOCALAPPDATA%\NetTruder\state\launch-blocked.txt` exists, run `Launch.cmd`; `%LOCALAPPDATA%\NetTruder\agent.heartbeat` appears before the console opens and the ENGINE chip leaves IDLE on the first action.
- **Does not prove:** That the engine runs on a host without the refusal, that the endpoint rule is bypassed (it is not), or anything about detection quality. The agent helps only while its window is open.
- **Note:** retrospective, written after the push.

## 2026-12-09 12:24 UTC - Make every push say what it proves and what it does not

- **Commit:** the commit that contains this entry
- **Claim:** A push that changes program code now carries Claim, Probe and Does-not-prove trailers, checked by tools\push-claim.ps1, and the same claim text is committed in CLAIMS.md.
- **Probe:** tools\selfcheck.ps1 stays green; tools\push-claim.ps1 -Check prints the trailers and the ledger match for each unpushed commit.
- **Does not prove:** That any claim is true, that a green check finds every overclaim, or that a change improves detection quality. The gate reads the form of a claim, not the behaviour of the code.

## 2026-12-09 12:33 UTC - Give the push gate its own regression suite and close its holes

- **Commit:** the commit that contains this entry
- **Claim:** The push claim gate now scores any commit that states a claim, refuses an incomplete claim before committing, verifies against the branch upstream, and has its own eight-case regression suite in tests\claim-regression.ps1.
- **Probe:** tools\selfcheck.ps1 runs tests\claim-regression.ps1 and stays green; tools\push-claim.ps1 -Check prints the trailers and the ledger match for each unpushed commit.
- **Does not prove:** That the gate is correct, that a green run makes any claim true, or that the check finds every overclaim. It reads the form of a claim, not the behaviour of the code.
