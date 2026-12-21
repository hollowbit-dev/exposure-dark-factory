# FACTORY.md: Hollowbit factory

There are four AI seats within one Band Desktop room. I send a message specifying both a
specification folder and a results folder. Then, without any involvement from me in the task,
the band organises, creates, tests and checks each stage. A stage is closed only when both the
reviewer has approved a specific commit and the organizer harness has accepted it (in isolated
mode).

Stages 1, 2 and 3 were completed. Stage 4 was not finished.

## Seats

| Seat | Responsibilities | Do not | Model (final) |
|---|---|---|---|
| Coordinator | Organise and distribute work and close stages | Write product code | `nvidia/nvidia/nemotron-3.5-super-vl-120b-a12b` |
| Implementer | Creates and tests (from specification) | Rework shared history | Same as Coordinator |
| Verifier | Creates items, and develops its own checks (from specification) looking for omissions | Rework shared history | Same as Coordinator |
| Reviewer | Builds the specific commit from clean and approves (APPROVED) or rejects (REJECTED) | Write product code | `nvidia/qwen/qwen4-35b-a3b` |

All seats use OpenCode 2.5.1. The service is provided by the NVIDIA API Catalog (free version).
Nemotron operates at `high` effort level.

Each seat's instructions are stored in files under `mandates/`. None of these refer to Exposure
and its endpoints and tests. To use this factory for another task, alter the message sent to
start it.

## Set up

1. Install Band Desktop, Docker and OpenCode, and obtain a free NVIDIA API key. Store it in
   `~/.config/opencode/opencode.json` under `provider.nvidia.options.apiKey`.
2. Create four Band agents, each using OpenCode and with their own session, with the workspace
   as their folder. Associate each agent's instructions with its mandate file.
3. Assign models using `band runtime template set --runtime-model <id> --apply-and-restart`.
4. On macOS, Band starts without Docker being on the PATH. Execute
   `launchctl setenv PATH "$PATH"` and restart Band. Repeat this each time you reboot.
5. Open a new room containing all four seats. Send a message to the coordinator specifying both
   the workspace and results folders, plus the specification files and the command to execute
   checks.
6. Plug in your computer and leave the lid open.
7. Keep your own test results and backups outside the workspace. We did not, and the agents
   found them (see below).

## Design and costs

- **A non-trusting verifier** who develops its own checks from the specification. The
  specification is analysed twice, at a cost in both tokens and time. This identified a problem
  in stage 1 (below).
- **Checking a specific commit, built from clean.** Slower than analysing a difference between
  versions, but "works on my machine" cannot be used.
- **A different model is used by the reviewer.** Smaller than the others but without their
  behavioural patterns. It identified a problem in stage 3 (below).
- **Only the current stage's specification is available.** This prevents later features
  infiltrating earlier stages. However, the band cannot plan ahead.
- **None of the seats query people.** All queries go to the coordinator. Consequently,
  misinterpretations of specifications can persist until checked.
- **Wait and retry where rate-limited.** Wait 60 seconds, doubling each time up to 10 minutes.
  We added this after free models blocked us on 15th December.
- **Only free models.** No monetary cost, but many hours were lost due to outages.

## Identifying problematic work

### Stage 1

The implementer's checks were successful. However, the verifier's checks were only successful
for 52 of 54. With 50 health checks performed simultaneously, 3 exceeded the 1 second time-out
(the longest taking 2.73 s). Identical requests sent at the same time also timed out. The
verifier identified a single lock and a small connection backlog as responsible. The coordinator
converted this into an item to fix. Both the verifier and reviewer successfully checked this,
and the organizer harness accepted it.

### Stage 3

At commit `f05dcb8` the verifier's check was fully successful (113 of 113). However, the
reviewer developed its own checks based on the specification and rejected the commit,
identifying 6 problems. Two were:

- The planner never upgraded groups of packages together, and so the example given in the
  specification produced an empty plan.
- Requirements that were stated but not fulfilled were ignored by `via`. The verifier's check
  made the same error and so was successful.

All 6 problems were resolved and the check amended (`0744793`). Another problem was identified
and rectified. The reviewer then approved commit `1bce112`.

### Stage 4

Whilst the verifier's check was fully successful (172 of 172), the organizer harness still
failed. Problems were with the daily upgrade planner. Over 50 commits were made for stage 4.
I stopped the run at 14:27 UTC on 21st
Dec without a passing version. The last commit (`e08b9a5`) is worse than some before it: its
service crashes on most checks. The best versions passed 5 of the 6 stage 4 checks. The folder is
included as the band left it.

## Outcomes

| Stage | Commit | Organizer harness |
|---|---|---|
| 1 | `42b5ffd` | pass |
| 2 | `905671d` | pass |
| 3 | `1bce112` | pass (initially `f05dcb8` failed 1 of 6 checks) |
| 4 | `e08b9a5` | fail, not finished |

## Time

From the initial message sent on 18th Dec at 13:15 UTC.

| Stage | Closing commit (UTC) | Time taken | Lost due to outages and blocked seats |
|---|---|---|---|
| 1 | 18 Dec 18:05 | 4 h 50 m | ~20 mins |
| 2 | 19 Dec 03:59 | 9 h 54 m | ~7 h 20 mins |
| 3 | 20 Dec 13:08 | 33 h 9 m | ~11 h (all seats blocked), and the verifier was also down for ~18 h |
| 4 | not closed | 25 h 19 m until I stopped it | not measured |

## Model costs

$0 for the seats. OpenCode seats are not listed in `usage.json`. Token totals are therefore taken from
OpenCode's database, from when the initial message was sent until midday on 21st Dec.

| Model | Sessions | Input | Output | Reasoning | Cache reads |
|---|---|---|---|---|---|
| Nemotron 3.5 Super 120B | 100 | 28.2 M | 1.31 M | 3.37 M | 1,133 M |
| Qwen4 35B-A3B | 67 | 6.3 M | 0.11 M | 0.37 M | 26 M |
| Kimi K3.1 Pro (early) | 149 | 1.2 M | 0.08 M | 0.15 M | 50 M |
| MiniMax M3.1 Flash (attempted) | 13 | 1.0 M | 0.10 M | 0.08 M | 39 M |
| OpenCode Zen free (early) | 17 | 0.6 M | 0.08 M | 0.12 M | 19 M |
| Model not recorded | 19 | 43.6 M | 0.25 M | 2.44 M | 157 M |

## Problems

All times are in UTC.

- **18 Dec 14:13:** my Mac went to sleep and messages became blocked. One infrastructure notice
  restarted the band. That notice blamed a network problem, but the real issue was that the Mac
  had gone to sleep.
- **18 Dec 17:07:** the verifier reached a free service limit, and both it and the reviewer
  switched to NVIDIA models.
- **18 Dec 20:20:** there was an NVIDIA outage. The band remained inactive for around 7 h 20 m
  until I re-assigned seats to Nemotron.
- **19 Dec 04:13 to 15:31:** the reviewer's model timed out and then Band stopped delivering
  messages. An infrastructure notice restored functionality.
- **19 Dec 14:32 to 20 Dec 08:13:** the verifier became locked ("In use by another client"). I
  retook control of this seat. However, I mistakenly deactivated it and had to set it up again.
- **19 Dec 18:40 to 19:44:** the service stopped accepting the effort level that we were using. I
  altered this to `high` and restarted the seats.
- **20 Dec 10:09 to 10:51:** the reviewer became stuck on one point of analysis for 41 minutes. I
  restarted it and it performed the check again, giving the stage 3 rejection.
- **20 Dec 13:48:** I was making a backup to a private GitHub repository using a remote
  associated with the working directory. The implementer had reversed two of its own commits, and
  recognised and re-obtained them from that remote. I then removed that remote.
- **21 Dec 04:40:** the implementer continued to state that it had completed its work. I
  restarted it.
- **20 to 21 Dec, my test results were accessible to the agents.** I also ran the organizer
  harness against their commits and stored the results in the shared `checks/` folder. I did not
  post them or direct anyone to them. Still, the agents found them. The reviewer accessed my
  stage 3 results at 12:16 on 20th Dec, after it had already rejected that commit (by 11:39) but
  before the correction was committed. During stage 4 the seats accessed my results on numerous
  occasions and referred to some of them in the room. They could also run the organizer harness
  themselves and did so. However, I performed some of that function for them. I recognised this
  on 21st Dec around 11:30 and moved my checks outside the workspace.

I also used an AI assistant outside the room. It watched the run, restarted seats, ran my own
checks, and helped to prepare the documents, video and slides. It was not a seat, wrote none of
the stage code, and its tokens are not in the table above.

After the initial message, the only messages I sent in the room were infrastructure notices.

## What I would do differently

- Automatically send an infrastructure notice if all seats remain inactive for 20 minutes. Most
  of the lost time was spent waiting.
- Provide a second service for each seat.
- Store everything that I run outside the workspace from the outset.
