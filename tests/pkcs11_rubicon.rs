//! `src/commands/rubicon.rs` (the `avocado rubicon ...` commands) against a
//! fake avocado-vm hub, and `src/utils/pkcs11_devices.rs` against real PKCS#11
//! modules (a software TPM, and the read-only p11-kit trust module).
//!
//! Rubicon side: the spawned binary runs with HOME confined to a tempdir that
//! holds a "running" VM (its config lists the boards, its pidfile names this
//! test process, which is alive), a fake `ssh` first on PATH that plays the
//! in-VM agent (inventory, command results, console), and the shared fake
//! Connect API on loopback (also serving the firmware releases). Nothing
//! leaves the machine.

#![cfg(unix)]

#[path = "support/fake_connect.rs"]
mod fake_connect;
#[path = "common/fake_engine.rs"]
mod fake_engine;

mod rubicon {
    use super::fake_connect::{write_credentials, FakeConnect, Reply};
    use super::fake_engine::FakeEngine;
    use avocado_cli::commands::rubicon::mcuboot_version;
    use serde_json::{json, Value};
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};

    const ORG: &str = "org-1";
    const TOKEN: &str = "tok-rubicon";

    /// The in-VM agent as `ssh` sees it. It records every call, answers the
    /// agent's `ctl` requests from files the test wrote, plays a console, and
    /// hands back a path for a stashed token.
    const FAKE_SSH: &str = r#"#!/bin/sh
d=${RUBICON_FAKE_DIR:?}
n=$(( $(cat "$d/n" 2>/dev/null || echo 0) + 1 ))
echo "$n" > "$d/n"
for last; do :; done
case "$last" in
  *"avocado-vm-agent ctl")
    cat > "$d/req.$n"
    if grep -q '"op":"inventory"' "$d/req.$n"; then cat "$d/inventory.json"
    elif grep -q '"op":"configure"' "$d/req.$n"; then echo '{"ok":true}'
    elif grep -q '"command":"cancel"' "$d/req.$n"; then cat "$d/cancel.out" 2>/dev/null
    else cat "$d/command.out" 2>/dev/null; fi
    exit 0 ;;
  *mktemp*)
    cat > "$d/secret"
    echo /run/avocado-vm-agent/secret.AbC
    exit 0 ;;
  *)
    printf '%s' "$last" > "$d/console.cmd"
    [ -f "$d/console.out" ] && cat "$d/console.out"
    [ -f "$d/console.sleep" ] && exec sleep "$(cat "$d/console.sleep")"
    exit "$(cat "$d/console.exit" 2>/dev/null || echo 0)" ;;
esac
"#;

    pub struct Out {
        pub code: Option<i32>,
        pub stdout: String,
        pub stderr: String,
    }

    struct Rig {
        engine: FakeEngine,
        api: FakeConnect,
        fake: tempfile::TempDir,
        project: tempfile::TempDir,
        ws: tempfile::TempDir,
    }

    impl Rig {
        fn new() -> Self {
            let fake = tempfile::tempdir().unwrap();
            let ssh = fake.path().join("ssh");
            std::fs::write(&ssh, FAKE_SSH).unwrap();
            std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o755)).unwrap();
            Rig {
                engine: FakeEngine::new(),
                api: FakeConnect::start(),
                fake,
                project: tempfile::tempdir().unwrap(),
                ws: tempfile::tempdir().unwrap(),
            }
        }

        /// A running VM whose config lists `127.0.0.1:1` labelled `lab`.
        fn vm(self) -> Self {
            let dir = self.engine.home().join(".avocado/vm");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(
                dir.join("config.yaml"),
                "rubicons:\n  - address: 127.0.0.1:1\n    label: lab\n",
            )
            .unwrap();
            std::fs::write(dir.join("qemu.pid"), std::process::id().to_string()).unwrap();
            std::fs::write(dir.join("ssh-port"), "2222").unwrap();
            self.inventory(vec![board_one()])
        }

        fn login(self) -> Self {
            write_credentials(
                &self.engine.home().join(".config"),
                &self.api.base_url(),
                TOKEN,
                Some(ORG),
            );
            self
        }

        fn config(self, yaml: &str) -> Self {
            std::fs::write(self.project.path().join("avocado.yaml"), yaml).unwrap();
            self
        }

        fn inventory(self, boards: Vec<Value>) -> Self {
            let body = json!({"ok": true, "now": 1600, "inventory": {"rubicons": boards}});
            std::fs::write(self.fake.path().join("inventory.json"), body.to_string()).unwrap();
            self
        }

        /// The agent's answer to a command, one JSON event per line.
        fn command_out(self, events: &[Value]) -> Self {
            self.out_file("command.out", events)
        }

        fn out_file(self, name: &str, events: &[Value]) -> Self {
            let text: String = events.iter().map(|e| format!("{e}\n")).collect();
            std::fs::write(self.fake.path().join(name), text).unwrap();
            self
        }

        fn fake_file(&self, name: &str, text: &str) {
            std::fs::write(self.fake.path().join(name), text).unwrap();
        }

        fn cmd(&self, args: &[&str]) -> Command {
            let mut cmd = self.engine.command(env!("CARGO_BIN_EXE_avocado"), args);
            let path = cmd
                .get_envs()
                .find(|(k, _)| *k == "PATH")
                .and_then(|(_, v)| v)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            cmd.env("PATH", format!("{}:{path}", self.fake.path().display()))
                .env("RUBICON_FAKE_DIR", self.fake.path())
                .env("AVOCADO_VM_WORKSPACE", self.ws.path())
                .env("NO_PROXY", "127.0.0.1")
                .env("USER", "tester")
                .env_remove("AVOCADO_CONNECT_TOKEN")
                .env_remove("AVOCADO_CONNECT_URL")
                .env_remove("HTTP_PROXY")
                .env_remove("http_proxy")
                .current_dir(self.project.path());
            cmd
        }

        fn run(&self, args: &[&str]) -> Out {
            out(self.cmd(args).output().expect("run avocado"))
        }

        /// Every request the agent received, oldest first.
        fn agent_requests(&self) -> Vec<Value> {
            let mut files: Vec<(u32, PathBuf)> = std::fs::read_dir(self.fake.path())
                .unwrap()
                .flatten()
                .filter_map(|e| {
                    let n = e
                        .file_name()
                        .to_string_lossy()
                        .strip_prefix("req.")?
                        .parse();
                    Some((n.ok()?, e.path()))
                })
                .collect();
            files.sort();
            files
                .into_iter()
                .map(|(_, p)| serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap())
                .collect()
        }

        /// The one `command` request the agent got.
        fn agent_command(&self) -> Value {
            let mut cmds: Vec<Value> = self
                .agent_requests()
                .into_iter()
                .filter(|r| r["type"] == "command")
                .collect();
            assert_eq!(cmds.len(), 1, "agent commands: {cmds:?}");
            cmds.remove(0)
        }

        fn console_cmd(&self) -> String {
            std::fs::read_to_string(self.fake.path().join("console.cmd")).unwrap()
        }
    }

    /// The single request the fake got on `method path`.
    fn only_to(api: &FakeConnect, method: &str, path: &str) -> super::fake_connect::Recorded {
        let mut hits = api.requests_to(method, path);
        assert_eq!(hits.len(), 1, "requests to {method} {path}: {}", hits.len());
        hits.remove(0)
    }

    fn out(o: std::process::Output) -> Out {
        Out {
            code: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    /// Whitespace-normalized lines, so column padding is not what is asserted.
    fn lines(text: &str) -> Vec<String> {
        text.lines()
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn board_one() -> Value {
        json!({
            "address": "127.0.0.1:1", "name": "rb-one", "online": true, "claimed": false,
            "fw": "0.1.0+83", "model": "FRDM",
            "dut": {"power": true, "recovery": false},
            "queue": [{"id": "abcdef123456", "what": "provision",
                       "requested_by": "josh@lab", "since": 1000},
                      {"id": "abcdef999999", "what": "run", "since": 1200}],
            "console_writer": {"requested_by": "ann@mac", "since": 1000},
            "devices": [{"busid": "1-1", "vid": "0403", "pid": "6001"}],
        })
    }

    fn idle_board() -> Value {
        json!({"address": "127.0.0.1:1", "name": "rb-one", "online": true, "fw": "0.1.0+83",
               "dut": {"power": false, "recovery": false}})
    }

    fn pass_events() -> Vec<Value> {
        vec![
            json!({"type": "command_ack", "id": "j1"}),
            json!({"type": "command_queued", "position": 1, "now": 1600,
                   "ahead": [{"id": "abcdef123456", "what": "provision",
                              "requested_by": "josh@lab", "since": 1000}]}),
            json!({"type": "command_log", "lines": ["step power on"]}),
            json!({"type": "command_result", "status": "completed",
                   "result": {"status": "pass", "checks": [{"name": "boots", "status": "pass"}],
                              "from": "0.1.0+80", "to": "0.1.0+83"}}),
        ]
    }

    const RUN_CONFIG: &str = "default_target: qemux86-64\nrubicon:\n  default: lab\n  wiring:\n    power: PSU relay\n    in1: power LED\n  console:\n    baud: 57600\n    port: 2\n  run:\n    smoke:\n      - out:\n          power: \"off\"\n      - wait_ms: 5\n";

    const THIS_VM: &str = "rb-one (lab) at 127.0.0.1:1 on this machine's VM";

    fn image(major: u8, minor: u8, rev: u16, build: u32) -> Vec<u8> {
        let mut v = vec![0u8; 32];
        v[0..4].copy_from_slice(&0x96f3_b83du32.to_le_bytes());
        v[20] = major;
        v[21] = minor;
        v[22..24].copy_from_slice(&rev.to_le_bytes());
        v[24..28].copy_from_slice(&build.to_le_bytes());
        v
    }

    fn sha256_hex(b: &[u8]) -> String {
        Sha256::digest(b)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect()
    }

    // ---- the MCUboot header -------------------------------------------------

    #[test]
    fn mcuboot_version_reads_major_minor_revision_and_build() {
        assert_eq!(
            mcuboot_version(&image(1, 2, 3, 4000)).unwrap(),
            "1.2.3+4000"
        );
    }

    #[test]
    fn mcuboot_version_refuses_an_image_without_the_header_magic() {
        let err = mcuboot_version(&[0u8; 40]).unwrap_err().to_string();
        assert_eq!(
            err,
            "not an MCUboot image (no image header magic); use the signed .bin"
        );
        let short = mcuboot_version(&[1, 2]).unwrap_err().to_string();
        assert!(short.starts_with("not an MCUboot image"), "{short}");
    }

    #[test]
    fn mcuboot_version_refuses_a_header_cut_short_of_the_version() {
        let mut img = image(0, 1, 0, 1);
        img.truncate(27);
        assert_eq!(
            mcuboot_version(&img).unwrap_err().to_string(),
            "truncated MCUboot image (27 bytes, no full header)"
        );
    }

    // ---- list / show ---------------------------------------------------------

    #[test]
    fn list_prints_one_row_per_board_and_calls_a_board_with_a_queue_busy() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "local", "list"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(
            lines(&o.stdout),
            vec![
                "NAME LABEL ADDRESS HUB STATUS FW",
                "rb-one lab 127.0.0.1:1 this machine busy 0.1.0+83",
            ]
        );
    }

    #[test]
    fn list_calls_a_board_with_an_empty_queue_online() {
        let rig = Rig::new().vm().inventory(vec![idle_board()]);
        let o = rig.run(&["rubicon", "--via", "local", "list"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(
            lines(&o.stdout)[1],
            "rb-one lab 127.0.0.1:1 this machine online 0.1.0+83"
        );
    }

    #[test]
    fn list_says_unknown_when_the_hub_does_not_answer() {
        let rig = Rig::new().vm();
        // An inventory that is not JSON: the agent "did not answer".
        rig.fake_file("inventory.json", "not json\n");
        let o = rig.run(&["rubicon", "--via", "local", "list", "--output", "json"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["rubicons"][0]["status"], "unknown");
        assert!(
            v["rubicons"][0]["state"]
                .as_str()
                .unwrap()
                .starts_with("unknown (the hub didn't answer"),
            "{v}"
        );
    }

    #[test]
    fn list_json_has_status_hub_state_and_a_null_connect_error() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "local", "list", "--output", "json"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["connect_error"], Value::Null);
        let b = &v["rubicons"][0];
        assert_eq!(b["status"], "busy");
        assert_eq!(b["hub"], json!({"kind": "local"}));
        assert_eq!(b["name"], "rb-one");
        assert_eq!(b["label"], "lab");
        assert_eq!(b["state"], "online  fw 0.1.0+83  power on  recovery off");
    }

    #[test]
    fn list_under_auto_says_why_connect_was_not_consulted() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "list"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert!(
            o.stderr.contains(
                "(Connect not consulted: Not logged in. Run 'avocado connect auth login')"
            ),
            "{}",
            o.stderr
        );
        assert!(o.stdout.contains("rb-one"), "{}", o.stdout);
        // The same reason travels in the JSON.
        let j = rig.run(&["rubicon", "list", "--output", "json"]);
        let v: Value = serde_json::from_str(&j.stdout).unwrap();
        assert_eq!(
            v["connect_error"],
            "Not logged in. Run 'avocado connect auth login'"
        );
    }

    fn vms_reply(api: &FakeConnect) {
        api.on(
            "GET",
            "/api/orgs/org-1/vms",
            Reply::json(
                200,
                json!({"data": [
                    {"id": "vm-1", "vm": {"hostname": "lab-vm", "instance_id": "AAA"},
                     "rubicons": [{"address": "10.0.0.5", "name": "rb-c", "label": "bench",
                                   "online": true, "fw": "0.2.0+1"},
                                  {"address": "10.0.0.6", "name": "rb-d", "online": false,
                                   "error": "no route"}]},
                    {"id": "vm-2", "name": "other",
                     "rubicons": [{"address": "10.0.1.5", "name": "rb-e", "online": true}]},
                ]}),
            ),
        );
    }

    #[test]
    fn list_via_connect_names_each_boards_vm_and_state() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        let o = rig.run(&["rubicon", "--via", "connect", "list"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(
            lines(&o.stdout),
            vec![
                "NAME LABEL ADDRESS HUB STATUS FW",
                "rb-c bench 10.0.0.5 VM lab-vm online 0.2.0+1",
                "rb-d - 10.0.0.6 VM lab-vm offline -",
                "rb-e - 10.0.1.5 VM other online -",
            ]
        );
    }

    #[test]
    fn list_via_connect_with_vm_keeps_only_that_vms_boards() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        let o = rig.run(&["rubicon", "--via", "connect", "--vm", "vm-2", "list"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let rows = lines(&o.stdout);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert!(rows[1].starts_with("rb-e "), "{rows:?}");
    }

    #[test]
    fn list_via_connect_fails_when_not_logged_in() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "connect", "list"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr
                .contains("Not logged in. Run 'avocado connect auth login'"),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn show_prints_status_queue_outputs_wiring_model_and_devices() {
        let rig = Rig::new().vm().config(RUN_CONFIG);
        let o = rig.run(&["rubicon", "--via", "local", "show"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(
            lines(&o.stdout),
            vec![
                THIS_VM,
                "status: busy (dev mode)",
                "firmware: 0.1.0+83",
                "running provision abcdef12 by josh@lab, 10m",
                "waiting run abcdef99, 6m",
                "console (writer) by ann@mac, 10m",
                "power: on PSU relay",
                "recovery: off",
                "in1: ? power LED",
                "model: FRDM",
                "device: 1-1 0403:6001",
            ]
        );
    }

    #[test]
    fn show_reads_a_protocol_2_boards_generic_outputs() {
        let board = json!({"address": "127.0.0.1:1", "name": "rb-one", "online": true,
                           "claimed": true, "fw": "0.3.0+1",
                           "state": {"io": {"ssr1": true, "in1": false}}});
        let rig = Rig::new().vm().inventory(vec![board]);
        let o = rig.run(&["rubicon", "--via", "local", "show", "lab"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let l = lines(&o.stdout);
        assert_eq!(l[1], "status: online (claimed)");
        assert_eq!(&l[3..], ["in1: off", "ssr1: on"]);
        let j = rig.run(&[
            "rubicon", "--via", "local", "show", "lab", "--output", "json",
        ]);
        let v: Value = serde_json::from_str(&j.stdout).unwrap();
        assert_eq!(v["state"], "online  claimed  fw 0.3.0+1  in1 off, ssr1 on");
    }

    #[test]
    #[ignore = "bug: state() prints an output level reported as a word (\"high\") as `off`, while show's pin lines print the word"]
    fn state_keeps_an_output_level_the_hub_reports_as_a_word() {
        let board = json!({"address": "127.0.0.1:1", "name": "rb-one", "online": true,
                           "fw": "0.3.0+1", "state": {"io": {"in1": "high"}}});
        let rig = Rig::new().vm().inventory(vec![board]);
        let j = rig.run(&[
            "rubicon", "--via", "local", "show", "lab", "--output", "json",
        ]);
        let v: Value = serde_json::from_str(&j.stdout).unwrap();
        assert_eq!(v["state"], "online  dev mode  fw 0.3.0+1  in1 high");
    }

    #[test]
    fn show_says_why_a_board_is_offline() {
        let board = json!({"address": "127.0.0.1:1", "name": "rb-one", "online": false,
                           "error": "connection refused"});
        let rig = Rig::new().vm().inventory(vec![board]);
        let o = rig.run(&["rubicon", "--via", "local", "show", "lab"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(lines(&o.stdout)[1], "status: offline (connection refused)");
        let j = rig.run(&[
            "rubicon", "--via", "local", "show", "lab", "--output", "json",
        ]);
        let v: Value = serde_json::from_str(&j.stdout).unwrap();
        assert_eq!(v["state"], "offline (connection refused)");
    }

    #[test]
    fn show_json_is_the_one_board_object() {
        let rig = Rig::new().vm();
        let o = rig.run(&[
            "rubicon", "--via", "local", "show", "rb-one", "--output", "json",
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(v["address"], "127.0.0.1:1");
        assert_eq!(v["status"], "busy");
        assert_eq!(v["info"]["fw"], "0.1.0+83");
    }

    #[test]
    fn show_on_a_connect_board_reports_its_vm_in_json() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        let o = rig.run(&[
            "rubicon", "--via", "connect", "show", "bench", "--output", "json",
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let v: Value = serde_json::from_str(&o.stdout).unwrap();
        assert_eq!(
            v["hub"],
            json!({"kind": "connect", "vm": "vm-1", "vm_name": "lab-vm"})
        );
        assert_eq!(v["vm_instance"], "AAA");
    }

    #[test]
    fn show_refuses_a_label_two_local_boards_share() {
        let rig = Rig::new().vm();
        std::fs::write(
            rig.engine.home().join(".avocado/vm/config.yaml"),
            "rubicons:\n  - address: 127.0.0.1:1\n    label: lab\n  - address: 127.0.0.2:1\n    label: lab\n",
        )
        .unwrap();
        let o = rig.run(&["rubicon", "--via", "local", "show", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr
                .contains("\"lab\" matches several Rubicons; name one by its name or address:"),
            "{}",
            o.stderr
        );
        assert!(
            o.stderr.contains("rb-one (lab) at 127.0.0.1:1")
                && o.stderr.contains("127.0.0.2:1 (lab) at 127.0.0.2:1"),
            "{}",
            o.stderr
        );
        assert!(!o.stderr.contains("--vm picks the VM"), "{}", o.stderr);
    }

    #[test]
    fn show_for_a_stopped_vm_says_to_start_it() {
        let rig = Rig::new().vm();
        std::fs::remove_file(rig.engine.home().join(".avocado/vm/qemu.pid")).unwrap();
        let o = rig.run(&["rubicon", "--via", "local", "show", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "Rubicon \"lab\" belongs to this machine's avocado-vm, which is not running (`avocado vm start`)"
            ),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn show_for_a_board_nobody_drives_names_the_org_search() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        let o = rig.run(&["rubicon", "--via", "auto", "show", "ghost"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr
                .contains("no VM in this Connect org drives a Rubicon named \"ghost\""),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn show_refuses_a_connect_name_that_two_vms_both_drive_and_says_vm_picks() {
        let rig = Rig::new().login();
        rig.api.on(
            "GET",
            "/api/orgs/org-1/vms",
            Reply::json(
                200,
                json!({"data": [
                    {"id": "vm-1", "name": "one", "rubicons": [{"address": "10.0.0.5", "name": "rb-x"}]},
                    {"id": "vm-2", "name": "two", "rubicons": [{"address": "10.0.1.5", "name": "rb-x"}]},
                ]}),
            ),
        );
        let o = rig.run(&["rubicon", "--via", "connect", "show", "rb-x"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "\"rb-x\" matches several Rubicons; name one by its name or address:\n  rb-x at 10.0.0.5 on VM one\n  rb-x at 10.0.1.5 on VM two\n(--vm picks the VM)"
            ),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn show_names_a_project_config_that_does_not_load() {
        let rig = Rig::new().vm().config("default_target: [unclosed\n");
        let o = rig.run(&["rubicon", "--via", "local", "show", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(o.stderr.contains("loading avocado.yaml"), "{}", o.stderr);
    }

    // ---- add / remove / label (the VM's list, pushed to a running agent) ----

    #[test]
    fn label_rewrites_the_boards_label_and_pushes_it_to_the_agent() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "local", "label", "lab", "bench-2"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let cfg =
            std::fs::read_to_string(rig.engine.home().join(".avocado/vm/config.yaml")).unwrap();
        assert!(cfg.contains("label: bench-2"), "{cfg}");
        let pushed = rig
            .agent_requests()
            .into_iter()
            .find(|r| r["op"] == "configure")
            .expect("configure pushed");
        assert_eq!(
            pushed["rubicons"],
            json!([{"address": "127.0.0.1:1", "label": "bench-2"}])
        );
    }

    #[test]
    fn remove_drops_the_board_by_label_and_pushes_the_empty_list() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "local", "remove", "lab"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert!(
            o.stdout.contains("Rubicon 127.0.0.1:1 removed"),
            "{}",
            o.stdout
        );
        let pushed = rig
            .agent_requests()
            .into_iter()
            .find(|r| r["op"] == "configure")
            .expect("configure pushed");
        assert_eq!(pushed["rubicons"], json!([]));
    }

    #[test]
    fn add_stores_a_second_board() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "add", "127.0.0.2:1", "--label", "two"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert!(
            o.stdout.contains("Rubicon 127.0.0.2:1 added"),
            "{}",
            o.stdout
        );
        let cfg =
            std::fs::read_to_string(rig.engine.home().join(".avocado/vm/config.yaml")).unwrap();
        assert!(
            cfg.contains("127.0.0.2:1") && cfg.contains("label: two"),
            "{cfg}"
        );
    }

    // ---- run -----------------------------------------------------------------

    #[test]
    fn run_sends_the_profile_steps_to_the_hub_and_prints_its_log_and_checks() {
        let rig = Rig::new()
            .vm()
            .config(RUN_CONFIG)
            .command_out(&pass_events());
        let o = rig.run(&["rubicon", "--via", "local", "run", "smoke"]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert_eq!(
            lines(&o.stdout)[..4],
            [
                "job j1 accepted by the hub",
                "queued: position 1 on the board, behind provision abcdef12 by josh@lab, 10m",
                "step power on",
                "check boots: pass",
            ]
        );
        assert!(
            o.stdout.contains(&format!("smoke ran on {THIS_VM}")),
            "{}",
            o.stdout
        );
        let req = rig.agent_command();
        assert_eq!(req["command"], "rubicon_run");
        let p = &req["params"];
        assert_eq!(p["address"], "127.0.0.1:1");
        assert_eq!(p["name"], "smoke");
        assert_eq!(
            p["steps"],
            json!([{"out": {"power": "off"}}, {"wait_ms": 5}])
        );
        assert_eq!(
            p["wiring"],
            json!({"in1": "power LED", "power": "PSU relay"})
        );
        assert_eq!(p["console"], json!({"baud": 57600, "port": 2}));
        assert!(p["requested_by"].as_str().unwrap().starts_with("tester@"));
    }

    #[test]
    fn run_names_the_failure_when_the_job_does_not_pass() {
        let rig = Rig::new().vm().config(RUN_CONFIG).command_out(&[json!({
            "type": "command_result", "status": "completed",
            "result": {"status": "fail", "error": "boot timeout",
                       "checks": [{"name": "boots", "status": "fail"}]}})]);
        let o = rig.run(&["rubicon", "--via", "local", "run", "smoke"]);
        assert_eq!(o.code, Some(1));
        assert!(o.stdout.contains("check boots: fail"), "{}", o.stdout);
        assert!(
            o.stderr
                .contains(&format!("smoke on {THIS_VM} did not pass: boot timeout")),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn run_reports_a_hub_that_hangs_up_before_the_result() {
        let rig = Rig::new()
            .vm()
            .config(RUN_CONFIG)
            .command_out(&[json!({"type": "command_ack", "id": "j1"})]);
        let o = rig.run(&["rubicon", "--via", "local", "run", "smoke"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "the hub connection closed before the job finished (it keeps running in the VM)"
            ),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn run_without_a_project_says_the_profiles_come_from_the_project() {
        let rig = Rig::new().vm();
        let o = rig.run(&[
            "rubicon", "--via", "local", "run", "smoke", "--board", "lab",
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "`avocado rubicon run` reads run profiles from the project: no avocado.yaml here"
            ),
            "{}",
            o.stderr
        );
    }

    fn command_routes(api: &FakeConnect, state: Value) {
        api.on(
            "POST",
            "/api/orgs/org-1/vms/vm-1/commands",
            Reply::json(200, json!({"data": {"id": "c1"}})),
        );
        let logs = "/api/orgs/org-1/vms/vm-1/commands/c1/logs";
        api.on(
            "GET",
            logs,
            Reply::json(
                200,
                json!({"data": [{"lines": ["hub: powering on"]}], "next_after_seq": 1}),
            ),
        );
        api.on(
            "GET",
            logs,
            Reply::json(200, json!({"data": [], "next_after_seq": 1})),
        );
        api.on(
            "GET",
            "/api/orgs/org-1/vms/vm-1/commands/c1",
            Reply::json(200, json!({"data": state})),
        );
    }

    #[test]
    fn run_through_connect_queues_the_command_and_follows_its_logs() {
        let rig = Rig::new().login().config(RUN_CONFIG);
        vms_reply(&rig.api);
        command_routes(
            &rig.api,
            json!({"state": "completed",
                   "result": {"status": "pass", "checks": [{"name": "boots", "status": "pass"}]}}),
        );
        let o = rig.run(&[
            "rubicon", "--via", "connect", "run", "smoke", "--board", "bench",
        ]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert_eq!(
            lines(&o.stdout)[..2],
            ["hub: powering on", "check boots: pass"]
        );
        let post = only_to(&rig.api, "POST", "/api/orgs/org-1/vms/vm-1/commands");
        let body = post.json();
        assert_eq!(body["command"], "rubicon_run");
        assert_eq!(body["params"]["address"], "10.0.0.5");
        assert_eq!(body["params"]["name"], "smoke");
        let first_logs = &rig
            .api
            .requests_to("GET", "/api/orgs/org-1/vms/vm-1/commands/c1/logs")[0];
        assert_eq!(first_logs.query, "after_seq=-1");
    }

    #[test]
    fn run_through_connect_reports_an_expired_command() {
        let rig = Rig::new().login().config(RUN_CONFIG);
        vms_reply(&rig.api);
        command_routes(&rig.api, json!({"state": "expired", "result": null}));
        let o = rig.run(&[
            "rubicon", "--via", "connect", "run", "smoke", "--board", "bench",
        ]);
        assert_eq!(o.code, Some(1));
        assert!(o.stderr.contains("did not pass: expired"), "{}", o.stderr);
    }

    // ---- cancel --------------------------------------------------------------

    fn cancel_ok() -> Vec<Value> {
        vec![json!({"type": "command_result", "status": "completed", "result": {}})]
    }

    #[test]
    fn cancel_resolves_a_unique_id_prefix_and_asks_the_agent_to_cancel_it() {
        let rig = Rig::new().vm().out_file("cancel.out", &cancel_ok());
        let o = rig.run(&[
            "rubicon", "--via", "local", "cancel", "abcdef1", "--board", "lab",
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(o.stdout.trim(), "cancelled abcdef123456");
        let req = rig.agent_command();
        assert_eq!(req["command"], "cancel");
        assert_eq!(req["params"], json!({"id": "abcdef123456"}));
    }

    #[test]
    fn cancel_refuses_a_prefix_that_matches_two_jobs() {
        let rig = Rig::new().vm().out_file("cancel.out", &cancel_ok());
        let o = rig.run(&[
            "rubicon", "--via", "local", "cancel", "abcdef", "--board", "lab",
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "\"abcdef\" matches several jobs; give more of the id:\n  abcdef123456\n  abcdef999999"
            ),
            "{}",
            o.stderr
        );
        assert!(rig.agent_requests().iter().all(|r| r["type"] != "command"));
    }

    #[test]
    fn cancel_passes_an_id_not_in_the_queue_to_the_hub_as_given() {
        let rig = Rig::new().vm().out_file("cancel.out", &cancel_ok());
        let o = rig.run(&[
            "rubicon", "--via", "local", "cancel", "zzz", "--board", "lab",
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(o.stdout.trim(), "cancelled zzz");
        assert_eq!(rig.agent_command()["params"], json!({"id": "zzz"}));
    }

    #[test]
    fn cancel_reports_the_reason_the_hub_refused() {
        let rig = Rig::new().vm().out_file(
            "cancel.out",
            &[json!({"type": "command_result", "status": "failed",
                     "result": {"error": "not your job"}})],
        );
        let o = rig.run(&[
            "rubicon", "--via", "local", "cancel", "zzz", "--board", "lab",
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains("cancel zzz: not your job"),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn cancel_without_a_reason_says_refused() {
        let rig = Rig::new().vm().out_file(
            "cancel.out",
            &[json!({"type": "command_result", "status": "failed", "result": {}})],
        );
        let o = rig.run(&[
            "rubicon", "--via", "local", "cancel", "zzz", "--board", "lab",
        ]);
        assert_eq!(o.code, Some(1));
        assert!(o.stderr.contains("cancel zzz: refused"), "{}", o.stderr);
    }

    #[test]
    fn cancel_through_connect_queues_a_cancel_command() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        command_routes(&rig.api, json!({"state": "completed", "result": {}}));
        let o = rig.run(&[
            "rubicon", "--via", "connect", "cancel", "job-7", "--board", "bench",
        ]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert!(o.stdout.contains("cancelled job-7"), "{}", o.stdout);
        let body = only_to(&rig.api, "POST", "/api/orgs/org-1/vms/vm-1/commands").json();
        assert_eq!(
            body,
            json!({"command": "cancel", "params": {"id": "job-7"}})
        );
    }

    // ---- claim ---------------------------------------------------------------

    #[test]
    fn claim_through_this_vm_hands_over_the_orgs_public_key() {
        let rig = Rig::new().vm().login().command_out(&pass_events());
        rig.api.on(
            "GET",
            "/api/orgs/org-1/rubicon-claim",
            Reply::json(
                200,
                json!({"data": {"org_id": "org-1", "public_key": "PUBKEY"}}),
            ),
        );
        let o = rig.run(&["rubicon", "--via", "local", "claim", "lab"]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert!(
            o.stderr.contains(&format!(
                "Press SW2 on {THIS_VM} now (the LED blinks blue for 60 s)."
            )),
            "{}",
            o.stderr
        );
        assert!(
            o.stdout.contains(&format!(
                "{THIS_VM} is claimed: actions now need tokens from Connect"
            )),
            "{}",
            o.stdout
        );
        let req = rig.agent_command();
        assert_eq!(req["command"], "rubicon_claim");
        assert_eq!(req["params"]["address"], "127.0.0.1:1");
        assert_eq!(req["params"]["org"], "org-1");
        assert_eq!(req["params"]["public_key"], "PUBKEY");
    }

    #[test]
    fn claim_says_only_org_admins_can_fetch_the_key() {
        let rig = Rig::new().vm().login();
        rig.api.on(
            "GET",
            "/api/orgs/org-1/rubicon-claim",
            Reply::json(403, json!({"error": "forbidden"})),
        );
        let o = rig.run(&["rubicon", "--via", "local", "claim", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains("the org's claim key (org admins only)"),
            "{}",
            o.stderr
        );
        assert!(rig.agent_requests().iter().all(|r| r["type"] != "command"));
    }

    #[test]
    fn claim_through_connect_sends_only_the_address() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        command_routes(
            &rig.api,
            json!({"state": "completed", "result": {"status": "pass"}}),
        );
        let o = rig.run(&["rubicon", "--via", "connect", "claim", "bench"]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        let body = only_to(&rig.api, "POST", "/api/orgs/org-1/vms/vm-1/commands").json();
        assert_eq!(
            body,
            json!({"command": "rubicon_claim", "params": {"address": "10.0.0.5"}})
        );
    }

    // ---- console / logs ------------------------------------------------------

    #[test]
    fn logs_prints_the_history_without_following() {
        let rig = Rig::new().vm();
        rig.fake_file("console.out", "boot line 1\nboot line 2\n");
        let o = rig.run(&["rubicon", "--via", "local", "logs", "lab"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(o.stdout, "boot line 1\nboot line 2\n");
        assert_eq!(
            rig.console_cmd(),
            "avocado-vm-agent console '127.0.0.1:1' --history --no-follow"
        );
    }

    #[test]
    fn logs_follow_drops_the_no_follow_flag() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "local", "logs", "-f", "lab"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(
            rig.console_cmd(),
            "avocado-vm-agent console '127.0.0.1:1' --history"
        );
    }

    #[test]
    fn console_read_only_passes_the_projects_baud_and_port() {
        let rig = Rig::new().vm().config(RUN_CONFIG);
        let o = rig.run(&[
            "rubicon",
            "--via",
            "local",
            "console",
            "lab",
            "--read-only",
            "--for",
            "5",
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(
            rig.console_cmd(),
            "avocado-vm-agent console '127.0.0.1:1' --history --baud 57600 --port 2"
        );
    }

    #[test]
    fn console_with_piped_stdin_writes_as_the_requesting_user() {
        let rig = Rig::new().vm();
        let mut cmd = rig.cmd(&["rubicon", "--via", "local", "console", "lab", "--for", "5"]);
        cmd.stdin(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        drop(child.stdin.take());
        let o = out(child.wait_with_output().unwrap());
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let cmd = rig.console_cmd();
        assert!(
            cmd.starts_with(
                "avocado-vm-agent console '127.0.0.1:1' --write --history --by 'tester@"
            ),
            "{cmd}"
        );
    }

    #[test]
    fn console_reports_the_exit_status_of_a_failed_session() {
        let rig = Rig::new().vm();
        rig.fake_file("console.exit", "3");
        let o = rig.run(&["rubicon", "--via", "local", "console", "lab", "--read-only"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr
                .contains("console session ended with exit status: 3"),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn console_for_a_limit_kills_a_session_that_outlives_it() {
        let rig = Rig::new().vm();
        rig.fake_file("console.sleep", "30");
        let start = std::time::Instant::now();
        let o = rig.run(&[
            "rubicon",
            "--via",
            "local",
            "console",
            "lab",
            "--read-only",
            "--for",
            "1",
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert!(
            start.elapsed() < std::time::Duration::from_secs(20),
            "the limit did not end the session: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn console_ends_with_interrupted_on_sigterm() {
        let rig = Rig::new().vm();
        rig.fake_file("console.sleep", "30");
        let child = rig
            .cmd(&["rubicon", "--via", "local", "console", "lab", "--read-only"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let marker = rig.fake.path().join("console.cmd");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while !marker.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "console never started"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        // SAFETY: signalling the child this test spawned.
        unsafe { libc::kill(child.id() as libc::pid_t, libc::SIGTERM) };
        let o = out(child.wait_with_output().unwrap());
        assert_eq!(o.code, Some(1));
        assert!(o.stderr.contains("console interrupted"), "{}", o.stderr);
    }

    #[test]
    fn console_on_a_connect_board_says_it_is_only_reachable_from_that_vms_host() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        let o = rig.run(&["rubicon", "--via", "connect", "logs", "bench"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "the console of bench (bench) at 10.0.0.5 on VM lab-vm is only reachable from that VM's host for now"
            ) || o.stderr.contains("is only reachable from that VM's host for now"),
            "{}",
            o.stderr
        );
    }

    fn claimed_board() -> Value {
        json!({"address": "127.0.0.1:1", "name": "rb-one", "online": true, "claimed": true,
               "fw": "0.3.0+1"})
    }

    #[test]
    fn console_on_a_claimed_board_stashes_a_connect_token_in_the_guest() {
        let rig = Rig::new().vm().login().inventory(vec![claimed_board()]);
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-tokens",
            Reply::json(200, json!({"data": {"token": "T0K"}})),
        );
        let o = rig.run(&["rubicon", "--via", "local", "logs", "lab"]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        let body = only_to(&rig.api, "POST", "/api/orgs/org-1/rubicon-tokens").json();
        assert_eq!(body, json!({"name": "rb-one", "scopes": ["console"]}));
        assert_eq!(
            std::fs::read_to_string(rig.fake.path().join("secret")).unwrap(),
            "T0K"
        );
        let cmd = rig.console_cmd();
        assert!(
            cmd.ends_with(
                "--token \"$(cat '/run/avocado-vm-agent/secret.AbC'; rm -f '/run/avocado-vm-agent/secret.AbC')\""
            ),
            "{cmd}"
        );
        assert!(
            !cmd.contains("T0K"),
            "the token is on the command line: {cmd}"
        );
    }

    #[test]
    fn console_on_a_claimed_board_without_a_login_says_to_log_in() {
        let rig = Rig::new().vm().inventory(vec![claimed_board()]);
        let o = rig.run(&["rubicon", "--via", "local", "logs", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "the board is claimed: commands need a token from Connect (`avocado connect auth login`)"
            ),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn console_on_a_claimed_board_errors_when_connect_sends_no_token() {
        let rig = Rig::new().vm().login().inventory(vec![claimed_board()]);
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-tokens",
            Reply::json(200, json!({"data": {}})),
        );
        let o = rig.run(&["rubicon", "--via", "local", "logs", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains("Connect sent no token for rb-one"),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn console_on_a_claimed_board_that_has_not_said_its_name_waits_for_it() {
        let rig = Rig::new().vm().inventory(vec![json!({
            "address": "127.0.0.1:1", "online": true, "claimed": true})]);
        let o = rig.run(&["rubicon", "--via", "local", "logs", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr
                .contains("the board is claimed but has not said its name yet"),
            "{}",
            o.stderr
        );
    }

    // ---- update --------------------------------------------------------------

    fn update_events() -> Vec<Value> {
        vec![json!({"type": "command_result", "status": "completed",
                    "result": {"status": "pass", "from": "0.1.0+80", "to": "0.1.0+83"}})]
    }

    fn write_image(rig: &Rig, bytes: &[u8]) -> String {
        let p = rig.project.path().join("fw.bin");
        std::fs::write(&p, bytes).unwrap();
        p.to_string_lossy().into_owned()
    }

    #[test]
    fn update_file_publishes_the_image_in_the_share_and_names_it_by_sha() {
        let rig = Rig::new().vm().command_out(&update_events());
        let img = image(0, 1, 0, 83);
        let file = write_image(&rig, &img);
        let o = rig.run(&[
            "rubicon", "--via", "local", "update", "lab", "--file", &file,
        ]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        let sha = sha256_hex(&img);
        assert!(
            o.stderr
                .contains(&format!("firmware 0.1.0+83 ({}, 0 KiB)", &sha[..12])),
            "{}",
            o.stderr
        );
        assert!(
            o.stdout
                .contains(&format!("{THIS_VM} updated: 0.1.0+80 -> 0.1.0+83")),
            "{}",
            o.stdout
        );
        let published = rig
            .ws
            .path()
            .canonicalize()
            .unwrap()
            .join(format!(".avocado/hub-firmware/{sha}.bin"));
        assert_eq!(std::fs::read(&published).unwrap(), img);
        let fw = &rig.agent_command()["params"]["firmware"];
        assert_eq!(fw["sha256"], sha.as_str());
        assert_eq!(fw["version"], "0.1.0+83");
        assert!(
            fw["url"]
                .as_str()
                .unwrap()
                .ends_with(&format!("/.avocado/hub-firmware/{sha}.bin")),
            "{fw}"
        );
        assert_eq!(rig.agent_command()["command"], "rubicon_update");
    }

    #[test]
    fn update_file_keeps_an_image_already_published() {
        let rig = Rig::new().vm().command_out(&update_events());
        let img = image(0, 1, 0, 83);
        let file = write_image(&rig, &img);
        let dir = rig
            .ws
            .path()
            .canonicalize()
            .unwrap()
            .join(".avocado/hub-firmware");
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join(format!("{}.bin", sha256_hex(&img)));
        std::fs::write(&target, b"already there").unwrap();
        let o = rig.run(&[
            "rubicon", "--via", "local", "update", "lab", "--file", &file,
        ]);
        assert_eq!(o.code, Some(0), "{}", o.stderr);
        assert_eq!(std::fs::read(&target).unwrap(), b"already there");
        let leftovers: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(leftovers.len(), 1, "temp file left behind");
    }

    #[test]
    fn update_failing_on_the_board_names_the_hubs_error() {
        let rig = Rig::new().vm().command_out(&[json!({
            "type": "command_result", "status": "completed",
            "result": {"status": "fail", "error": "image rolled back"}})]);
        let file = write_image(&rig, &image(0, 1, 0, 83));
        let o = rig.run(&[
            "rubicon", "--via", "local", "update", "lab", "--file", &file,
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(&format!(
                "update of {THIS_VM} did not pass: image rolled back"
            )),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn update_refuses_a_file_that_is_not_an_mcuboot_image() {
        let rig = Rig::new().vm();
        let file = write_image(&rig, &[7u8; 64]);
        let o = rig.run(&[
            "rubicon", "--via", "local", "update", "lab", "--file", &file,
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr
                .contains("not an MCUboot image (no image header magic)"),
            "{}",
            o.stderr
        );
        assert!(rig.agent_requests().iter().all(|r| r["type"] != "command"));
    }

    #[test]
    fn update_with_a_missing_file_names_it() {
        let rig = Rig::new().vm();
        let o = rig.run(&[
            "rubicon",
            "--via",
            "local",
            "update",
            "lab",
            "--file",
            "/nonexistent/fw.bin",
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains("read /nonexistent/fw.bin"),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn update_needs_exactly_one_of_file_or_version() {
        let rig = Rig::new().vm();
        let o = rig.run(&["rubicon", "--via", "local", "update", "lab"]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains("give exactly one of --file or --version"),
            "{}",
            o.stderr
        );
    }

    fn release(api: &FakeConnect, img: &[u8], sums_name: &str, advertised_sha: &str) {
        api.on(
            "GET",
            "/v0.1.0.83/SHA256SUMS",
            Reply::raw(200, format!("{advertised_sha} *{sums_name}\n")),
        );
        api.on(
            "GET",
            "/v0.1.0.83/rubicon-micro-0.1.0.83.signed.bin",
            Reply::raw(200, img.to_vec()),
        );
    }

    #[test]
    fn update_version_downloads_the_release_and_checks_its_sha() {
        let rig = Rig::new().vm().command_out(&update_events());
        let img = image(0, 1, 0, 83);
        release(
            &rig.api,
            &img,
            "rubicon-micro-0.1.0.83.signed.bin",
            &sha256_hex(&img).to_uppercase(),
        );
        let o = rig
            .cmd(&[
                "rubicon",
                "--via",
                "local",
                "update",
                "lab",
                "--version",
                "v0.1.0+83",
            ])
            .env("AVOCADO_RUBICON_RELEASES", rig.api.base_url())
            .output()
            .unwrap();
        let o = out(o);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert!(o.stderr.contains("firmware 0.1.0+83 ("), "{}", o.stderr);
        assert_eq!(
            rig.agent_command()["params"]["firmware"]["sha256"],
            sha256_hex(&img).as_str()
        );
    }

    #[test]
    fn update_version_refuses_an_image_that_does_not_match_the_release_sums() {
        let rig = Rig::new().vm();
        let img = image(0, 1, 0, 83);
        release(
            &rig.api,
            &img,
            "rubicon-micro-0.1.0.83.signed.bin",
            &"0".repeat(64),
        );
        let o = out(rig
            .cmd(&[
                "rubicon",
                "--via",
                "local",
                "update",
                "lab",
                "--version",
                "0.1.0.83",
            ])
            .env("AVOCADO_RUBICON_RELEASES", rig.api.base_url())
            .output()
            .unwrap());
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(&format!(
                "rubicon-micro-0.1.0.83.signed.bin: sha256 {}, the release says {}",
                sha256_hex(&img),
                "0".repeat(64)
            )),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn update_version_names_a_release_that_lacks_the_asset() {
        let rig = Rig::new().vm();
        release(&rig.api, b"", "some-other-file.bin", &"1".repeat(64));
        let o = out(rig
            .cmd(&[
                "rubicon",
                "--via",
                "local",
                "update",
                "lab",
                "--version",
                "0.1.0.83",
            ])
            .env("AVOCADO_RUBICON_RELEASES", rig.api.base_url())
            .output()
            .unwrap());
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains(
                "rubicon-micro-0.1.0.83.signed.bin is not in release v0.1.0.83's SHA256SUMS"
            ),
            "{}",
            o.stderr
        );
    }

    #[test]
    fn update_version_for_an_unpublished_release_fails_on_the_http_status() {
        let rig = Rig::new().vm();
        let o = out(rig
            .cmd(&[
                "rubicon",
                "--via",
                "local",
                "update",
                "lab",
                "--version",
                "9.9.9.9",
            ])
            .env("AVOCADO_RUBICON_RELEASES", rig.api.base_url())
            .output()
            .unwrap());
        assert_eq!(o.code, Some(1));
        assert!(o.stderr.contains("404"), "{}", o.stderr);
    }

    #[test]
    fn update_through_connect_registers_the_image_and_sends_only_its_id() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        command_routes(
            &rig.api,
            json!({"state": "completed",
                   "result": {"status": "pass", "from": "0.1.0+80", "to": "0.1.0+83"}}),
        );
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-firmwares",
            Reply::json(200, json!({"data": {"id": "fw1"}})),
        );
        let img = image(0, 1, 0, 83);
        let file = write_image(&rig, &img);
        let o = rig.run(&[
            "rubicon", "--via", "connect", "update", "bench", "--file", &file,
        ]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert!(
            o.stderr.contains("firmware 0.1.0+83 already in Connect"),
            "{}",
            o.stderr
        );
        let reg = only_to(&rig.api, "POST", "/api/orgs/org-1/rubicon-firmwares").json();
        assert_eq!(reg["firmware"]["version"], "0.1.0+83");
        assert_eq!(reg["firmware"]["sha256"], sha256_hex(&img).as_str());
        assert_eq!(reg["firmware"]["size_bytes"], img.len());
        let cmd = only_to(&rig.api, "POST", "/api/orgs/org-1/vms/vm-1/commands").json();
        assert_eq!(
            cmd,
            json!({"command": "rubicon_update",
                   "params": {"address": "10.0.0.5", "firmware_id": "fw1"}})
        );
        assert!(
            o.stdout.contains("updated: 0.1.0+80 -> 0.1.0+83"),
            "{}",
            o.stdout
        );
    }

    #[test]
    fn update_through_connect_uploads_the_parts_when_the_org_lacks_the_image() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        command_routes(
            &rig.api,
            json!({"state": "completed", "result": {"status": "pass"}}),
        );
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-firmwares",
            Reply::json(
                200,
                json!({"data": {"id": "fw2", "upload": {"parts": [
                    {"part_number": 1, "upload_url": rig.api.url("/put/1")}]}}}),
            ),
        );
        rig.api.on(
            "PUT",
            "/put/1",
            Reply::empty(200).header("etag", "\"etag-1\""),
        );
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-firmwares/fw2/complete",
            Reply::json(200, json!({"data": {}})),
        );
        let img = image(0, 1, 0, 83);
        let file = write_image(&rig, &img);
        let o = rig.run(&[
            "rubicon", "--via", "connect", "update", "bench", "--file", &file,
        ]);
        assert_eq!(o.code, Some(0), "{}\n{}", o.stdout, o.stderr);
        assert!(
            o.stderr.contains("firmware 0.1.0+83 uploaded to Connect"),
            "{}",
            o.stderr
        );
        let put = only_to(&rig.api, "PUT", "/put/1");
        assert_eq!(put.body, img);
        let done = only_to(
            &rig.api,
            "POST",
            "/api/orgs/org-1/rubicon-firmwares/fw2/complete",
        )
        .json();
        assert_eq!(done["parts"][0]["part_number"], 1);
        assert_eq!(done["parts"][0]["etag"], "\"etag-1\"");
    }

    #[test]
    fn update_through_connect_without_a_firmware_id_fails() {
        let rig = Rig::new().login();
        vms_reply(&rig.api);
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-firmwares",
            Reply::json(200, json!({"data": {}})),
        );
        let file = write_image(&rig, &image(0, 1, 0, 83));
        let o = rig.run(&[
            "rubicon", "--via", "connect", "update", "bench", "--file", &file,
        ]);
        assert_eq!(o.code, Some(1));
        assert!(o.stderr.contains("no firmware id"), "{}", o.stderr);
    }

    #[test]
    fn update_all_updates_each_online_board_once_and_fails_if_any_failed() {
        let rig = Rig::new().login();
        // Two online boards in two VMs; the second VM's command fails.
        rig.api.on(
            "GET",
            "/api/orgs/org-1/vms",
            Reply::json(
                200,
                json!({"data": [
                    {"id": "vm-1", "vm": {"hostname": "lab-vm"},
                     "rubicons": [{"address": "10.0.0.5", "name": "rb-c", "online": true},
                                  {"address": "10.0.0.6", "name": "rb-d", "online": false}]},
                    {"id": "vm-2", "name": "other",
                     "rubicons": [{"address": "10.0.1.5", "name": "rb-e", "online": true},
                                  {"address": "10.0.1.9", "name": "rb-c", "online": true}]},
                ]}),
            ),
        );
        rig.api.on(
            "POST",
            "/api/orgs/org-1/rubicon-firmwares",
            Reply::json(200, json!({"data": {"id": "fw1"}})),
        );
        for (vm, cid, state, result) in [
            (
                "vm-1",
                "c1",
                "completed",
                json!({"status": "pass", "to": "0.1.0+83"}),
            ),
            ("vm-2", "c2", "failed", json!({"error": "rolled back"})),
        ] {
            rig.api.on(
                "POST",
                &format!("/api/orgs/org-1/vms/{vm}/commands"),
                Reply::json(200, json!({"data": {"id": cid}})),
            );
            rig.api.on(
                "GET",
                &format!("/api/orgs/org-1/vms/{vm}/commands/{cid}/logs"),
                Reply::json(200, json!({"data": [], "next_after_seq": null})),
            );
            rig.api.on(
                "GET",
                &format!("/api/orgs/org-1/vms/{vm}/commands/{cid}"),
                Reply::json(200, json!({"data": {"state": state, "result": result}})),
            );
        }
        let file = write_image(&rig, &image(0, 1, 0, 83));
        let o = rig.run(&[
            "rubicon", "--via", "connect", "update", "--all", "--file", &file,
        ]);
        assert_eq!(o.code, Some(1), "{}\n{}", o.stdout, o.stderr);
        // rb-c shows twice (two hubs) and updates once: three boards, two
        // online after de-duplication by name... rb-e and the first rb-c.
        let rows = lines(&o.stdout);
        assert!(rows.contains(&"BOARD RESULT".to_string()), "{rows:?}");
        assert!(
            rows.iter()
                .any(|r| r.ends_with("updated") && r.contains("rb-c at 10.0.0.5")),
            "{rows:?}"
        );
        assert!(
            rows.iter().any(|r| r.contains("rb-e at 10.0.1.5")
                && r.contains("FAILED:")
                && r.contains("rolled back")),
            "{rows:?}"
        );
        assert!(
            o.stderr.contains("1 of 2 Rubicons not updated"),
            "{}",
            o.stderr
        );
        let posted = rig
            .api
            .requests_to("POST", "/api/orgs/org-1/vms/vm-2/commands");
        assert_eq!(posted.len(), 1, "the duplicate rb-c was updated twice");
    }

    #[test]
    fn update_all_with_nothing_online_says_so() {
        let rig = Rig::new().login();
        rig.api.on(
            "GET",
            "/api/orgs/org-1/vms",
            Reply::json(
                200,
                json!({"data": [{"id": "vm-1", "name": "x",
                    "rubicons": [{"address": "10.0.0.6", "name": "rb-d", "online": false}]}]}),
            ),
        );
        let file = write_image(&rig, &image(0, 1, 0, 83));
        let o = rig.run(&[
            "rubicon", "--via", "connect", "update", "--all", "--file", &file,
        ]);
        assert_eq!(o.code, Some(1));
        assert!(
            o.stderr.contains("no online Rubicons to update"),
            "{}",
            o.stderr
        );
    }
}

/// `src/utils/pkcs11_devices.rs`. Everything that only needs a PKCS#11 module
/// runs against the read-only p11-kit trust module (present wherever p11-kit
/// is installed); key generation, lookup and signing run against a software
/// TPM, in one test (one swtpm, one token) and follow the convention of
/// `pkcs11_integration_test.rs`: a missing prerequisite fails, and only a
/// developer's `AVOCADO_ALLOW_NO_SWTPM=1` outside CI skips it, loudly.
mod pkcs11 {
    use avocado_cli::utils::pkcs11_devices::*;
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::object::{Attribute, ObjectClass};
    use cryptoki::session::Session;
    use sha2::{Digest, Sha256};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio};
    use std::sync::{Mutex, MutexGuard};
    use std::time::Duration;

    static ENV: Mutex<()> = Mutex::new(());

    /// Holds the process-wide env lock and restores what the test changed.
    struct Env {
        _lock: MutexGuard<'static, ()>,
        saved: Vec<(&'static str, Option<OsString>)>,
    }

    impl Env {
        fn new() -> Self {
            Env {
                _lock: ENV.lock().unwrap_or_else(|e| e.into_inner()),
                saved: Vec::new(),
            }
        }

        fn set(&mut self, key: &'static str, value: impl AsRef<std::ffi::OsStr>) {
            self.saved.push((key, std::env::var_os(key)));
            std::env::set_var(key, value);
        }

        fn unset(&mut self, key: &'static str) {
            self.saved.push((key, std::env::var_os(key)));
            std::env::remove_var(key);
        }
    }

    impl Drop for Env {
        fn drop(&mut self) {
            for (k, v) in self.saved.drain(..).rev() {
                match v {
                    Some(v) => std::env::set_var(k, v),
                    None => std::env::remove_var(k),
                }
            }
        }
    }

    fn in_ci() -> bool {
        std::env::var("CI").map(|v| v == "true").unwrap_or(false)
    }

    /// `Some(reason)` is a missing prerequisite the caller may skip on, only
    /// as a developer outside CI who opted out; anything else panics.
    fn skip_or_fail(reason: &str) -> bool {
        let opted_out = std::env::var("AVOCADO_ALLOW_NO_SWTPM").map(|v| v == "1") == Ok(true);
        if opted_out && !in_ci() {
            eprintln!("SKIPPED (AVOCADO_ALLOW_NO_SWTPM=1): {reason}");
            return true;
        }
        panic!("prerequisite missing: {reason}. AVOCADO_ALLOW_NO_SWTPM=1 skips it locally; CI=true never does.");
    }

    fn trust_module() -> Option<PathBuf> {
        [
            "/usr/lib/pkcs11/p11-kit-trust.so",
            "/usr/lib64/pkcs11/p11-kit-trust.so",
            "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
            "/usr/lib/aarch64-linux-gnu/pkcs11/p11-kit-trust.so",
        ]
        .into_iter()
        .map(PathBuf::from)
        .find(|p| p.exists())
    }

    /// An env pointing the library at the trust module, or `None` (skipped).
    fn with_trust_module() -> Option<(Env, Pkcs11)> {
        let Some(path) = trust_module() else {
            skip_or_fail("the p11-kit trust PKCS#11 module is not installed (p11-kit-modules)");
            return None;
        };
        let mut env = Env::new();
        env.set("PKCS11_MODULE_PATH", &path);
        let pkcs11 = Pkcs11::new(&path).expect("load the trust module");
        pkcs11
            .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
            .expect("initialize the trust module");
        Some((env, pkcs11))
    }

    fn token_labels(pkcs11: &Pkcs11) -> Vec<String> {
        pkcs11
            .get_slots_with_token()
            .unwrap()
            .into_iter()
            .map(|s| pkcs11.get_token_info(s).unwrap().label().to_string())
            .collect()
    }

    fn read_only_session(pkcs11: &Pkcs11) -> Session {
        let slot = pkcs11.get_slots_with_token().unwrap()[0];
        pkcs11.open_ro_session(slot).unwrap()
    }

    // ---- parsing and formatting ------------------------------------------------

    #[test]
    fn device_types_parse_case_insensitively_and_print_their_names() {
        assert_eq!("TPM".parse::<DeviceType>().unwrap(), DeviceType::Tpm);
        assert_eq!("yk".parse::<DeviceType>().unwrap(), DeviceType::Yubikey);
        assert_eq!(
            "YubiKey".parse::<DeviceType>().unwrap(),
            DeviceType::Yubikey
        );
        assert_eq!("Auto".parse::<DeviceType>().unwrap(), DeviceType::Auto);
        assert_eq!(
            ["TPM", "YubiKey", "Auto"],
            [
                DeviceType::Tpm.to_string(),
                DeviceType::Yubikey.to_string(),
                DeviceType::Auto.to_string()
            ]
        );
        assert_eq!(
            "hsm".parse::<DeviceType>().unwrap_err().to_string(),
            "Unsupported device type 'hsm'. Supported: tpm, yubikey, auto"
        );
    }

    #[test]
    fn auth_methods_parse_and_env_names_the_pin_variable() {
        assert!(matches!(
            "NONE".parse::<Pkcs11AuthMethod>().unwrap(),
            Pkcs11AuthMethod::None
        ));
        assert!(matches!(
            "prompt".parse::<Pkcs11AuthMethod>().unwrap(),
            Pkcs11AuthMethod::Prompt
        ));
        match "env".parse::<Pkcs11AuthMethod>().unwrap() {
            Pkcs11AuthMethod::EnvVar(v) => assert_eq!(v, "AVOCADO_PKCS11_PIN"),
            other => panic!("{other:?}"),
        }
        assert_eq!(
            "touch".parse::<Pkcs11AuthMethod>().unwrap_err().to_string(),
            "Unsupported auth method 'touch'. Supported: none, prompt, env"
        );
    }

    #[test]
    fn key_algorithms_name_themselves_for_the_registry() {
        assert_eq!(KeyAlgorithm::EccP256.as_str(), "ecdsa-p256");
        assert_eq!(KeyAlgorithm::Rsa2048.as_str(), "rsa2048");
    }

    #[test]
    fn device_auth_none_is_empty_and_env_reads_the_named_variable() {
        let mut env = Env::new();
        assert_eq!(get_device_auth(&Pkcs11AuthMethod::None).unwrap(), "");
        env.set("AVOCADO_COV_PIN_SET", "123456");
        assert_eq!(
            get_device_auth(&Pkcs11AuthMethod::EnvVar("AVOCADO_COV_PIN_SET".into())).unwrap(),
            "123456"
        );
        env.unset("AVOCADO_COV_PIN_UNSET");
        let err =
            get_device_auth(&Pkcs11AuthMethod::EnvVar("AVOCADO_COV_PIN_UNSET".into())).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Environment variable 'AVOCADO_COV_PIN_UNSET' not set. Set it or use --auth prompt"
        );
    }

    #[test]
    fn keyid_is_the_full_hex_sha256_of_the_public_key() {
        assert_eq!(
            generate_keyid_from_public_key(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            generate_keyid_from_public_key(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn uris_escape_spaces_semicolons_and_equals_and_round_trip() {
        let uri = build_pkcs11_uri("my token;x=1", "key label");
        assert_eq!(
            uri,
            "pkcs11:token=my%20token%3Bx%3D1;object=key%20label;type=private"
        );
        assert_eq!(
            parse_pkcs11_uri(&uri).unwrap(),
            ("my token;x=1".to_string(), "key label".to_string())
        );
    }

    #[test]
    fn uri_parsing_ignores_other_attributes_and_rejects_incomplete_uris() {
        assert_eq!(
            parse_pkcs11_uri("pkcs11:id=%01;object=k;token=t;type=private").unwrap(),
            ("t".to_string(), "k".to_string())
        );
        assert_eq!(
            parse_pkcs11_uri("https://x").unwrap_err().to_string(),
            "Invalid PKCS#11 URI: must start with 'pkcs11:'"
        );
        assert_eq!(
            parse_pkcs11_uri("pkcs11:object=k").unwrap_err().to_string(),
            "PKCS#11 URI missing 'token' parameter"
        );
        assert_eq!(
            parse_pkcs11_uri("pkcs11:token=t").unwrap_err().to_string(),
            "PKCS#11 URI missing 'object' parameter"
        );
    }

    #[test]
    fn deleting_through_a_malformed_uri_fails_before_touching_a_device() {
        assert_eq!(
            delete_pkcs11_key("nonsense").unwrap_err().to_string(),
            "Invalid PKCS#11 URI: must start with 'pkcs11:'"
        );
    }

    // ---- locating the module --------------------------------------------------

    #[test]
    fn module_path_env_names_an_existing_file_or_fails() {
        let mut env = Env::new();
        let dir = tempfile::tempdir().unwrap();
        let module = dir.path().join("m.so");
        std::fs::write(&module, b"").unwrap();
        env.set("PKCS11_MODULE_PATH", &module);
        assert_eq!(get_pkcs11_module_path(&DeviceType::Tpm).unwrap(), module);
        let missing = dir.path().join("gone.so");
        env.set("PKCS11_MODULE_PATH", &missing);
        assert_eq!(
            get_pkcs11_module_path(&DeviceType::Tpm)
                .unwrap_err()
                .to_string(),
            format!(
                "PKCS11_MODULE_PATH set but file does not exist: {}",
                missing.display()
            )
        );
    }

    fn fake_module(path: &Path) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"").unwrap();
    }

    #[test]
    fn module_search_finds_exact_subdirectory_and_versioned_names_in_ld_library_path() {
        let mut env = Env::new();
        env.unset("PKCS11_MODULE_PATH");
        env.unset("LD_LIBRARY_PATH");
        // What the host provides without our directory: when it already has a
        // YubiKey module the search stops there and our files are not reached.
        let host = get_pkcs11_module_path(&DeviceType::Yubikey);
        let lib = tempfile::tempdir().unwrap();
        env.set("LD_LIBRARY_PATH", lib.path());
        let cases = [
            "libykcs11.so",
            "pkcs11/libykcs11.so",
            "libykcs11.so.2.3",
            "pkcs11/libykcs11.so.2",
        ];
        for case in cases {
            let _ = std::fs::remove_dir_all(lib.path());
            let want = lib.path().join(case);
            fake_module(&want);
            let got = get_pkcs11_module_path(&DeviceType::Yubikey).unwrap();
            if host.is_err() {
                assert_eq!(got, want, "case {case}");
            }
        }
    }

    #[test]
    fn module_search_failure_names_the_package_and_where_it_looked() {
        let mut env = Env::new();
        env.unset("PKCS11_MODULE_PATH");
        env.set("LD_LIBRARY_PATH", "/nonexistent-avocado-cov");
        // A host that already has a module for the device ends the search
        // there; only a device nothing on the host serves can fail.
        for (device, name) in [
            (DeviceType::Tpm, "TPM"),
            (DeviceType::Yubikey, "YubiKey"),
            (DeviceType::Auto, "Auto"),
        ] {
            let Err(err) = get_pkcs11_module_path(&device) else {
                continue;
            };
            let msg = err.to_string();
            assert!(
                msg.starts_with(&format!("{name} PKCS#11 module not found. Set PKCS11_MODULE_PATH or install the appropriate package:")),
                "{msg}"
            );
            assert!(
                msg.contains("- YubiKey: libykcs11-1 or opensc-pkcs11"),
                "{msg}"
            );
            assert!(msg.contains("Searched in: "), "{msg}");
            assert!(
                msg.contains("/usr/lib") && msg.contains("/nonexistent-avocado-cov"),
                "{msg}"
            );
        }
    }

    #[test]
    fn opening_a_session_through_a_missing_module_names_the_missing_file() {
        let mut env = Env::new();
        env.set("PKCS11_MODULE_PATH", "/nonexistent/module.so");
        let err = init_pkcs11_session(&DeviceType::Auto, None, "", &Pkcs11AuthMethod::None)
            .expect_err("must fail");
        assert_eq!(
            err.to_string(),
            "PKCS11_MODULE_PATH set but file does not exist: /nonexistent/module.so"
        );
    }

    #[test]
    fn opening_a_session_through_a_file_that_is_not_a_module_says_it_failed_to_load() {
        let mut env = Env::new();
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("not-a-module.so");
        std::fs::write(&bogus, b"not an ELF").unwrap();
        env.set("PKCS11_MODULE_PATH", &bogus);
        let err = init_pkcs11_session(&DeviceType::Tpm, None, "", &Pkcs11AuthMethod::None)
            .expect_err("must fail");
        assert_eq!(err.to_string(), "Failed to load PKCS#11 module");
        let del = delete_pkcs11_key("pkcs11:token=tpm;object=k").unwrap_err();
        assert_eq!(del.to_string(), "Failed to load PKCS#11 module");
    }

    // ---- against a real (read-only) module ----------------------------------

    #[test]
    fn discovering_a_token_without_a_label_takes_the_first_slot() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let labels = token_labels(&pkcs11);
        let (slot, info) = discover_device_token(&pkcs11, &DeviceType::Auto, None).unwrap();
        assert_eq!(info.label(), labels[0]);
        assert_eq!(slot, pkcs11.get_slots_with_token().unwrap()[0]);
    }

    #[test]
    fn discovering_a_token_by_label_ignores_surrounding_spaces() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let labels = token_labels(&pkcs11);
        let last = labels.last().unwrap().trim().to_string();
        let (_, info) =
            discover_device_token(&pkcs11, &DeviceType::Auto, Some(&format!("  {last} "))).unwrap();
        assert_eq!(info.label().trim(), last);
    }

    #[test]
    fn discovering_an_unknown_token_lists_the_tokens_there_are() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let labels = token_labels(&pkcs11);
        let err = discover_device_token(&pkcs11, &DeviceType::Tpm, Some("no-such-token"))
            .unwrap_err()
            .to_string();
        assert_eq!(
            err,
            format!(
                "Token 'no-such-token' not found. Available tokens: {}",
                labels.join(", ")
            )
        );
    }

    #[test]
    fn deleting_a_key_on_an_unknown_token_names_the_token_for_every_device_guess() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let labels = token_labels(&pkcs11).join(", ");
        // Token labels guessed as TPM, YubiKey (yubi, piv) and anything else.
        for token in ["my-tpm", "yubi-5", "PIV card", "other"] {
            let err = delete_pkcs11_key(&build_pkcs11_uri(token, "k")).unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("Token '{token}' not found. Available tokens: {labels}"),
                "token {token}"
            );
        }
    }

    #[test]
    fn a_read_only_token_refuses_a_read_write_session_through_init() {
        let Some((_env, _pkcs11)) = with_trust_module() else {
            return;
        };
        let err = init_pkcs11_session(&DeviceType::Auto, None, "", &Pkcs11AuthMethod::None)
            .expect_err("the trust token is read-only");
        assert_eq!(err.to_string(), "Failed to open PKCS#11 session");
    }

    #[test]
    fn looking_up_a_key_on_a_token_without_keys_says_none_are_available() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let session = read_only_session(&pkcs11);
        let keys = session
            .find_objects(&[Attribute::Class(ObjectClass::PUBLIC_KEY)])
            .unwrap();
        assert!(keys.is_empty(), "the trust module grew public keys");
        let err = find_existing_key(&session, "absent").unwrap_err();
        assert_eq!(
            err.to_string(),
            "No key found with label 'absent'. Available keys: none"
        );
    }

    #[test]
    fn signing_with_a_label_that_has_no_private_key_names_the_label() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let session = read_only_session(&pkcs11);
        let err = sign_with_pkcs11_device(&session, "absent", b"data", "").unwrap_err();
        assert_eq!(err.to_string(), "No private key found with label 'absent'");
    }

    #[test]
    fn generating_a_key_on_a_read_only_session_fails_for_both_algorithms() {
        let Some((_env, pkcs11)) = with_trust_module() else {
            return;
        };
        let session = read_only_session(&pkcs11);
        for algorithm in [KeyAlgorithm::EccP256, KeyAlgorithm::Rsa2048] {
            let err = generate_keypair(&session, "k", &algorithm).unwrap_err();
            assert_eq!(
                err.to_string(),
                "Failed to generate key pair in PKCS#11 device",
                "{algorithm:?}"
            );
        }
    }

    // ---- against a software TPM ----------------------------------------------

    struct Swtpm {
        process: Option<Child>,
        dir: PathBuf,
    }

    impl Swtpm {
        fn start() -> Self {
            let dir = std::env::temp_dir().join(format!("tpm-cov-{}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let port = 2421;
            let process = Command::new("swtpm")
                .args([
                    "socket",
                    "--tpmstate",
                    &format!("dir={}", dir.display()),
                    "--tpm2",
                    "--ctrl",
                    &format!("type=tcp,port={}", port + 1),
                    "--server",
                    &format!("type=tcp,port={port}"),
                    "--flags",
                    "not-need-init",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("start swtpm");
            std::thread::sleep(Duration::from_millis(500));
            let tcti = format!("swtpm:host=127.0.0.1,port={port}");
            std::env::set_var("TPM2TOOLS_TCTI", &tcti);
            std::env::set_var("TPM2_PKCS11_TCTI", &tcti);
            let startup = Command::new("tpm2_startup").arg("-c").output().unwrap();
            assert!(
                startup.status.success(),
                "tpm2_startup: {}",
                String::from_utf8_lossy(&startup.stderr)
            );
            Swtpm {
                process: Some(process),
                dir,
            }
        }
    }

    impl Drop for Swtpm {
        fn drop(&mut self) {
            if let Some(mut p) = self.process.take() {
                let _ = p.kill();
                let _ = p.wait();
            }
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn have(tool: &str) -> bool {
        Command::new(tool)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    }

    #[test]
    #[ignore = "needs a provisioned tpm2-pkcs11 store (TPM2_PKCS11_STORE); CI has none and it has not run green anywhere yet. Run with --ignored once the store is provisioned"]
    fn a_software_tpm_generates_finds_and_signs_with_ecc_and_rsa_keys() {
        let mut env = Env::new();
        let missing = if !have("swtpm") {
            Some("swtpm is not on PATH (install: sudo apt install swtpm swtpm-tools)")
        } else if get_pkcs11_module_path(&DeviceType::Tpm).is_err() {
            Some("the TPM PKCS#11 library is not installed (install: sudo apt install libtpm2-pkcs11-1)")
        } else {
            None
        };
        if let Some(reason) = missing {
            skip_or_fail(reason);
            return;
        }
        env.unset("TPM2TOOLS_TCTI");
        env.unset("TPM2_PKCS11_TCTI");
        let _tpm = Swtpm::start();
        let (pkcs11, session) =
            init_pkcs11_session(&DeviceType::Tpm, None, "", &Pkcs11AuthMethod::None)
                .expect("open a session on the TPM token");

        let (ecc_pub, ecc_id, ecc_algo) =
            generate_keypair(&session, "cov-ecc", &KeyAlgorithm::EccP256).unwrap();
        assert_eq!(ecc_algo, "ecdsa-p256");
        assert_eq!(ecc_id, generate_keyid_from_public_key(&ecc_pub));
        let (rsa_pub, rsa_id, rsa_algo) =
            generate_keypair(&session, "cov-rsa", &KeyAlgorithm::Rsa2048).unwrap();
        assert_eq!(rsa_algo, "rsa2048");
        assert_eq!(rsa_id, generate_keyid_from_public_key(&rsa_pub));
        assert_ne!(ecc_id, rsa_id);

        // Lookup: exact label, then a label with stray spaces (the second
        // pass matches on the trimmed label), then a label that is not there.
        let (found_pub, found_id, found_algo, priv_label) =
            find_existing_key(&session, "cov-ecc").unwrap();
        assert_eq!(
            (found_pub, found_id, found_algo.as_str()),
            (ecc_pub, ecc_id.clone(), "ecdsa-p256")
        );
        assert_eq!(priv_label, "cov-ecc");
        let (_, spaced_id, _, _) = find_existing_key(&session, " cov-ecc ").unwrap();
        assert_eq!(spaced_id, ecc_id);
        let (_, rsa_found_id, rsa_found_algo, _) = find_existing_key(&session, "cov-rsa").unwrap();
        assert_eq!((rsa_found_id, rsa_found_algo.as_str()), (rsa_id, "rsa2048"));
        let err = find_existing_key(&session, "missing")
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("No key found with label 'missing'. Available keys: ")
                && err.contains("'cov-ecc'")
                && err.contains("'cov-rsa'"),
            "{err}"
        );

        // Signing: ECDSA gives raw r||s, RSA a modulus-sized signature.
        let hash = Sha256::digest(b"cov signing payload");
        assert_eq!(
            sign_with_pkcs11_device(&session, "cov-ecc", &hash, "")
                .unwrap()
                .len(),
            64
        );
        assert_eq!(
            sign_with_pkcs11_device(&session, "cov-rsa", &hash, "")
                .unwrap()
                .len(),
            256
        );
        assert_eq!(
            sign_with_pkcs11_device(&session, "cov-nothing", &hash, "")
                .unwrap_err()
                .to_string(),
            "No private key found with label 'cov-nothing'"
        );

        // The token the keys live on, by its own label.
        let label = token_labels(&pkcs11)[0].trim().to_string();
        let uri = build_pkcs11_uri(&label, "cov-ecc");
        assert_eq!(
            parse_pkcs11_uri(&uri).unwrap(),
            (label.clone(), "cov-ecc".to_string())
        );
        let err = discover_device_token(&pkcs11, &DeviceType::Tpm, Some("no-such-token"))
            .unwrap_err()
            .to_string();
        assert!(
            err.starts_with("Token 'no-such-token' not found. Available tokens: "),
            "{err}"
        );
    }
}
