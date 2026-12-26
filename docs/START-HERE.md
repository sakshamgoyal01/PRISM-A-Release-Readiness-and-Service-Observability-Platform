# Start here • Your first day with PRISM

**Private team deployment:** [Install the team host, invite a reviewer and monitor a service](single-host/START.md). Start the installed HTTPS team workspace and collector with `prism-host`. Use `prism ui --port 0` for private scans.

Imagine you are about to send a project to your team. You want to know three things. **What went wrong? Where do I fix it? Did the fix work?** You can answer all three with the tiny practice project in this guide. Then you can try sharing, monitoring, and recovery.

## 1. Get PRISM onto your computer

These steps follow the tested Mac setup. You need Python 3.11 or newer. Python 3.13 is a good choice. The first install needs internet access to download the tools PRISM uses to display its pages. The first lesson works without Docker, a team account, scanner downloads, or an AI key.

1. On the project's GitHub page, click the green **Code** button, then **Download ZIP**.
2. In **Downloads**, double-click the ZIP. Open the new folder. You should see **start.sh**, **README.md**, and a **docs** folder. This is the PRISM folder. The ZIP you just downloaded contains the app itself.
3. Open **Terminal** on your Mac. Type `cd` followed by a **space**, drag the PRISM folder from Finder into Terminal, and press **Return**. This tells Terminal which folder to work in.
4. Copy the command below into Terminal and press **Return**.

```sh
bash start.sh
```

If Terminal asks you to install Python, use the macOS Python 3.13 installer from [Python downloads](https://www.python.org/downloads/macos/), reopen Terminal, and repeat steps 3 and 4.

**What you should see:** installation messages the first time, then a line beginning **Practice folder**, followed by a local browser address. The browser opens **Overview**. If it doesn't open automatically, use the **private operator link** printed in your terminal. Keep this link to yourself. Leave Terminal running while you use the browser.

The launcher installs PRISM from the downloaded source. It keeps the practice project, software environment, private reports, and practice team database together in a hidden folder called `.prism-start` inside this checkout. Each time you return, run the same command from the same folder.

## 2. Find your first issue

1. On **Overview**, choose **Private on this computer**. Leave the optional model and API key blank. Click **Continue to scan**.
2. In Terminal, copy the full path printed after **Practice folder**. Paste it into **Local folder, ZIP or file path** on the Scans page. Using the path lets PRISM reopen this same folder after you change it.
3. Under **Checks to run**, select only **gha.permissions**. This checks how much permission a GitHub job asks for. Click **Run scan**.
4. Expect **BLOCK**. Open the first finding. The practice project's `.github/workflows/check.yml` asks for `write-all` on line 3. This means a job that only needs to read files has asked to write as well. Find the job name, file, line, and suggested correction on the page.

For your own project, **Choose folder** and **Choose ZIP** open your device picker. Click **Run scan** after choosing. For an upload, you will select the updated copy again when verifying a fix.

## 3. Fix it and prove it

Open a **second Terminal window** and repeat the `cd` and drag step from section 1. Leave the first window running. Paste this whole block into the second window. It changes one line in the practice project.

```sh
.prism-start/venv/bin/python - <<'PY'
from pathlib import Path
file = Path(".prism-start/practice-project/.github/workflows/check.yml")
file.write_text(file.read_text().replace("permissions: write-all", "permissions: read-all"))
PY
```

Back in the browser, click **Rerun and verify against this scan**. Expect **PASS** and **1 resolved** for the selected check. The old report still says BLOCK. The new report records the successful check. You have completed your first scan-to-fix cycle.

## 4. Try a job that actually runs

The first lesson read a workflow file. This lesson executes its small Bash job in a disposable local container. Use the practice project or another project you trust.

1. Start Docker Desktop. In the second terminal run `docker pull ubuntu:24.04` once to download the runner.
2. From the practice scan, choose **Check CI/CD and run a local trial**. Keep the practice path, clear the other checks, select **Run supported Bash jobs in local Docker**, and click **Run scan**.
3. Look under **CI/CD verification**. The job named **build** fails at step 2 with exit code 1 because it expects a file called `ready.txt`.
4. Create that file with the command below. Click **Rerun local jobs and verify against this scan**. Expect **PASS** and a resolved finding.

```sh
touch .prism-start/practice-project/ready.txt
```

## 5. Try the other private scan features

| Your question | What to do | What to look for |
| --- | --- | --- |
| What else can I scan? | Choose the included folder `fixtures/repositories/monorepo` or your own project. Use **Verify selected tools** before running. | The inventory lists services, files, pipelines and images. Coverage says which checks completed. |
| What tools do I need? | Run `bash start.sh prism tools`. Install Semgrep for source code, Gitleaks for secrets, Trivy for dependencies, images and configuration, and taudit for supported pipelines. For Trivy, run `bash start.sh prism tools --update` with internet access. | Tool versions and advisory readiness. A missing tool explains a gap while other checks can still return findings. [Install commands and versions](../README.md#install) |
| Which finding should I fix first? | Open **Fix first** on a blocked result. Filter by priority or check. For images, open the image, package, advisory and individual occurrence. | Exact evidence and a suggested fix. Private triage labels and notes help track work. JSON and CSV export the selected findings. |
| Can I change the release rules? | Open **Policy, environment and baseline** when scanning. Try the sample policy and its named development or production environment. | The report records the revision, policy, waiver effects and coverage. [Example policy](../fixtures/phase3/policy.json) · [Policy guide](guides/policy.md) |
| Can a model explain a fix? | Choose OpenAI or Anthropic in setup and supply your own model and key. On a finding, open **Get model guidance for this finding**, read the redacted preview, and approve it if you want to send it. | Model advice is optional. Use the rerun to verify the correction. |
| Can I check a running app? | Name your own loopback test service in its project's `prism.toml`. Start `bash start.sh prism observe SERVICE --project PATH` using its configured name and project path. Send your normal test traffic through the printed proxy, stop it, then scan the project. | Passive observations from the traffic you sent. [Configuration example](../README.md#built-images-and-runtime-services-prismtoml) |
| Can I use Terminal instead? | Try `bash start.sh prism runs`. Copy a run ID and use `bash start.sh prism show RUN_ID` with that ID. | The same saved result as the browser. [CLI guide](CLI.md) |

**Reading results:** PASS means the selected checks passed. REVIEW means there is evidence to inspect. BLOCK means the policy found a blocker. INCOMPLETE means required evidence is missing. Always read **Coverage**, even on a blocked run.

## 6. Make a local practice team

A **workspace** is a team's space. A **project** is one thing the team looks after. A **token** is a secret sign-in code for one person. The private scan above needed no login. Shared pages need a project and a token with the right role.

In the second terminal, run these commands **once**. They make a practice workspace called **release** and a project called **widget** in this launcher's local team database.

```sh
bash start.sh prism-team project release widget example/widget
bash start.sh prism-team person alice
bash start.sh prism-team grant release widget alice owner
bash start.sh prism-team person ben
bash start.sh prism-team grant release widget ben reviewer
```

Keep the two printed tokens separately and privately. Running `person` again issues a replacement token. In **Team access**, sign in with Alice's token and select **release / widget**. Ben's reviewer token lets you see what the reviewer can do.

Open a private run and expand **Share with a project**. It shows a mapping command that connects that local project to the team project. Run it in the second terminal, putting `bash start.sh` before `prism-team` so it uses the same database. Preview the redacted summary, check its destination, then approve. Sign in as Ben and open **Release reviews** to see the shared copy. To hand off one issue, select the finding, assign Ben, preview the correction and location, and approve that handoff.

For a real remote team, ask its operator for the hosted PRISM address, workspace, project and your token. Select **Share with a hosted PRISM team** on Overview. A GitHub repository URL points to source code; the team destination is the running PRISM service. [Hosting, roles and GitHub setup](guides/team.md)

## Try SENTINEL with a practice signal

From the PRISM folder, start the local demo in a second terminal:

```sh
.prism-start/venv/bin/python fixtures/telemetry/try_sentinel.py
```

Open the printed **Saved evidence** link and sign in with the demo credentials from Terminal. A new demo starts with an empty history. Click **Refresh**, then **Saved evidence**. In **Observation history**, look for the synthetic reading of **12.5 requests/s** and its observation time. Reload the saved page: the row count stays the same. Refresh collects another reading.

Stop the demo with Control+C. Run the command again and open the same saved link to see your earlier readings. This isolated demo uses loopback ports 18640 (reviewer), 18642 (owner), and 18641 (metrics) and stores its practice database under `.prism-start/sentinel-demo/`.

To try the project owner’s controls, stop the demo and start it in owner mode.

```sh
.prism-start/venv/bin/python fixtures/telemetry/try_sentinel.py --owner
```

Open the printed owner link on port 18642 in your regular browser and keep the terminal running. Enter `demo-owner` and the password printed in Terminal. **Collection schedules** lets you set placement and interval, enable collection, or disable an existing schedule. Use **Connect monitoring endpoint** on this page to add your own Prometheus or Grafana source. [Endpoint setup and worker command](guides/services.md#connect-a-metrics-endpoint-from-the-owner-screen). Scheduled sampling requires a running collector. **Saved observations** opens the same service history you saw as the reviewer.

## 7. Walk through the team pages

Start with **Infrastructure** and **Recovery**. They have sample data in the download. Monitoring pages need a registered service and a source that can answer requests. Empty pages on a new installation are expected.

| Open | First action | What success looks like |
| --- | --- | --- |
| **Release reviews** | Open the summary you shared as Alice. To practice PR actions, configure the local GitHub stand-in using the guide, associate the shared revision, and click **Refresh PR**. | Ben can reopen the same report. For a connected PR, the page shows its head revision, publication status and eligible job reruns. [Release review guide](guides/team.md#connect-a-repository) |
| **Infrastructure** | Select `fixtures/phase5/inputs/plan.json`, policy `fixtures/phase5/policy.json`, and environment `production`. Run the review. Share it to request approval. | The database replacement shows its resource, owner and required approver. Ben can review the shared change. Live AWS drift checks need an authorized read-only account. [Infrastructure guide](guides/infrastructure.md) |
| **Services** | As Alice, select **Register a service**. Start with the sample configuration, replace the sample identifiers and placeholder source addresses with a deployment and read-only sources your team controls, then register. Open the service and choose **Refresh**. | A successful observation shows its source time and deployment. **Saved evidence** reopens that observation. [Sample registration](../fixtures/phase6/service.example.json) · [Source setup](guides/services.md) |
| **Incidents** | Configure an operational source, its owner and an approved alert destination. Observe a missed backup or stale output in a test environment. Open its incident, acknowledge it, and review fresh recovery evidence before closure. | The timeline records what happened, who acknowledged it, and why it could close. Objectives and capacity views show unknown when measurements are insufficient. [Signals and incident walkthrough](guides/incidents.md) |
| **Recovery** | As Alice, choose **Register a recovery plan**. Paste the contents of the sample plan and dataset into their separate boxes. Sign in as Ben and approve the plan, then return as Alice to run a drill. | With the guide's sample times, backup A misses the data-loss target. A linked retest on backup B meets it. Ben reviews handback and can reopen the JSON and PDF. [Plan](../fixtures/phase8/plan.json) · [Dataset](../fixtures/phase8/data.json) · [Drill times and steps](guides/recovery.md) |
| **Governance** | First complete a shared production infrastructure change and a reviewed recovery drill for the workload. Create Pat with `bash start.sh prism-team person pat` and grant Pat the owner role as above. As Pat, register a pilot with Alice as service owner and Ben as independent reviewer. Enter the shared report ID, change key, recovery ID and reviewed revision from those pages. | The three people can exercise separate duties, review access, collect receipts and sign a decision. The guide covers retention, backup and restore. [Pilot walkthrough](guides/governance.md) |
| **Services → Saved evidence → Collection schedules** | As owner, select a registered source and enable a shared schedule. In the second terminal run `bash start.sh prism-worker --once` for one pass, or `bash start.sh prism-worker` to keep collecting. | A sample appears when the schedule is due and the source responds, even with the browser closed. Disable the schedule to stop scheduled reads. Teams with Kubernetes can also deploy node-local collectors. [Collection and Kubernetes guide](guides/collection.md) |

When following a detailed guide in this practice setup, use `bash start.sh prism-team …`, `bash start.sh prism …`, or `bash start.sh prism-worker …` for its commands. The launcher has already installed the app and selected the practice database. For commands requiring `PRISM_TEAM_TOKEN`, use the token of the person performing that action.

## 8. Stop, come back, or get unstuck

- **To stop:** click the first Terminal window and press **Control+C**. Stop a running worker the same way in its own window.
- **To come back:** open Terminal in the same downloaded folder and run `bash start.sh`. Your edits, reports, and practice team are still there. Sign in again after a restart.
- **“No such file or directory: start.sh”:** you are in a different folder. Repeat the Finder drag step and run `ls start.sh` to confirm.
- **The browser link has expired:** use the new launcher link printed in Terminal. The launcher chooses an available port each time.
- **The scan says partial or incomplete:** expand the affected check under **Coverage**. Look for the missing file, tool, database, image, or connection named there.
- **The Docker trial says unverified:** start Docker Desktop, run `docker image inspect ubuntu:24.04`, and check the recorded reason. A job is verified only after it actually executes.
- **You see an empty team page:** confirm the project in **Team access**, check your role, and complete the registration or sharing step for that page.

[Full feature list](FEATURES.md) · [Product flowchart](FLOWCHART.md) · [All documentation](README.md)
