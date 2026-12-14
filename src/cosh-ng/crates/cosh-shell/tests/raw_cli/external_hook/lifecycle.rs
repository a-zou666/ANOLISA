use super::*;

#[test]
fn raw_cli_successful_external_hook_kills_background_descendants() {
    let home = temp_shell_home("external-hook-success-descendant");
    let marker = home.join("marker");
    let pid_file = home.join("pids");
    let body = format!(
        "#!/bin/sh\n# cosh-hook: success-descendant\n# match-commands: echo\n# timeout: {HOOK_TIMEOUT_MS}ms\n(sleep {MARKER_DELAY_SECS}; : > '{}') >/dev/null 2>&1 </dev/null &\necho $$ $! > '{}'\nprintf '%s' '{{\"hook_id\":\"success-descendant\",\"severity\":\"warning\",\"title\":\"SUCCESS DESCENDANT FINDING\",\"description\":\"d\",\"suggestion\":\"s\"}}'\n",
        marker.display(),
        pid_file.display()
    );
    install_user_hook(&home, "success_descendant.sh", &body);

    let (session, session_started) = spawn_hook_session(&home, b"echo hook-success-descendant\n");
    session_started.recv().expect("raw CLI session to start");
    let pids = wait_for_pids(&pid_file, 2);
    let ready_at = std::time::Instant::now();
    let output = session.join().expect("join raw CLI hook session");
    let pids = pids.unwrap_or_else(|| panic!("hook did not record PIDs: {output}"));
    let _cleanup = HookPidCleanup(pids.clone());

    assert!(output.contains("SUCCESS DESCENDANT FINDING"), "{output}");
    assert_process_gone(pids[1], "successful external hook completion");
    assert_marker_never_written(&marker, ready_at, "successful external hook completion");
    let _ = fs::remove_dir_all(&home);
}

fn wait_for_pids(path: &Path, count: usize) -> Option<Vec<i32>> {
    let deadline = std::time::Instant::now() + Duration::from_secs(HOOK_START_TIMEOUT_SECS);
    loop {
        if let Ok(text) = fs::read_to_string(path) {
            let pids: Vec<i32> = text
                .split_whitespace()
                .filter_map(|token| token.parse().ok())
                .collect();
            if pids.len() == count {
                return Some(pids);
            }
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Whether `pid` can still execute code. Zombies and dead entries cannot
/// produce the delayed marker even if their PID table entries remain.
fn process_can_run(pid: i32) -> bool {
    let output = Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
        .expect("failed to run ps to check process state");
    let stat = String::from_utf8_lossy(&output.stdout);
    match stat.trim().chars().next() {
        Some('Z' | 'X') => false,
        Some(_) => true,
        None => {
            assert!(
                !output.status.success() && output.stderr.is_empty(),
                "ps failed without reporting that pid {pid} is absent: status={}, stderr={}",
                output.status,
                String::from_utf8_lossy(&output.stderr).trim()
            );
            false
        }
    }
}

fn assert_process_gone(pid: i32, context: &str) {
    let gone = (0..125).any(|_| {
        if process_can_run(pid) {
            thread::sleep(Duration::from_millis(20));
            false
        } else {
            true
        }
    });
    assert!(gone, "process {pid} survived {context}");
}

fn assert_marker_never_written(marker: &Path, ready_at: std::time::Instant, context: &str) {
    let deadline = ready_at + Duration::from_millis(5_500);
    if std::time::Instant::now() < deadline {
        thread::sleep(deadline - std::time::Instant::now());
    }
    assert!(!marker.exists(), "grandchild survived {context}");
}

#[test]
fn raw_cli_external_hook_timeout_kills_grandchildren() {
    let home = temp_shell_home("external-hook-group-kill");
    let marker = home.join("marker");
    let pid_file = home.join("pids");
    let body = format!(
        "#!/bin/sh\n# cosh-hook: group-kill-hook\n# match-commands: echo\n# timeout: {HOOK_TIMEOUT_MS}ms\n(sleep {MARKER_DELAY_SECS}; : > '{}') &\necho $$ $! > '{}'\nsleep 30\n",
        marker.display(),
        pid_file.display()
    );
    install_user_hook(&home, "group_kill.sh", &body);

    let (session, session_started) = spawn_hook_session(&home, b"echo hook-group-kill\n");
    session_started.recv().expect("raw CLI session to start");
    let pids = wait_for_pids(&pid_file, 2);
    let ready_at = std::time::Instant::now();
    let output = session.join().expect("join raw CLI hook session");
    let pids = pids.unwrap_or_else(|| panic!("hook did not record PIDs before timeout:\n{output}"));
    let _cleanup = HookPidCleanup(pids.clone());

    for pid in pids {
        assert_process_gone(pid, "the external hook timeout");
    }
    assert_marker_never_written(&marker, ready_at, "the external hook timeout");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn raw_cli_external_hook_ignoring_large_stdin_respects_deadline() {
    let home = temp_shell_home("external-hook-large-stdin");
    let pid_file = home.join("pid");
    let body = format!(
        "#!/bin/sh\n# cosh-hook: ignore-stdin-hook\n# match-commands: printf\n# timeout: {HOOK_TIMEOUT_MS}ms\necho $$ > '{}'\nsleep 30\n",
        pid_file.display()
    );
    install_user_hook(&home, "ignore_stdin.sh", &body);

    // Keep the serialized hook input larger than a pipe buffer without an
    // oversized output line, which bounded retention replaces fail-closed.
    let command = large_hook_input_command();
    let (session, session_started) = spawn_hook_session(&home, &command);
    session_started.recv().expect("raw CLI session to start");
    let pids = wait_for_pids(&pid_file, 1);
    let ready_at = std::time::Instant::now();
    let output = session.join().expect("join raw CLI hook session");
    let pids =
        pids.unwrap_or_else(|| panic!("hook did not record its PID before timeout:\n{output}"));
    let _cleanup = HookPidCleanup(pids.clone());

    assert!(
        ready_at.elapsed() < Duration::from_secs(4),
        "blocked stdin exceeded the hook deadline:\n{output}"
    );
    assert_process_gone(pids[0], "the external hook stdin-write timeout");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn raw_cli_external_hook_stdout_holder_is_killed() {
    let home = temp_shell_home("external-hook-stdout-holder");
    let marker = home.join("marker");
    let pid_file = home.join("pids");
    let body = format!(
        "#!/bin/sh\n# cosh-hook: stdout-holder-hook\n# match-commands: echo\n# timeout: {HOOK_TIMEOUT_MS}ms\n(sleep {MARKER_DELAY_SECS}; : > '{}') &\necho $$ $! > '{}'\nexit 0\n",
        marker.display(),
        pid_file.display()
    );
    install_user_hook(&home, "stdout_holder.sh", &body);

    let (session, session_started) = spawn_hook_session(&home, b"echo hook-stdout-holder\n");
    session_started.recv().expect("raw CLI session to start");
    let pids = wait_for_pids(&pid_file, 2);
    let ready_at = std::time::Instant::now();
    let output = session.join().expect("join raw CLI hook session");
    let pids = pids.unwrap_or_else(|| panic!("hook did not record PIDs before timeout:\n{output}"));
    let _cleanup = HookPidCleanup(pids.clone());

    assert!(
        ready_at.elapsed() < Duration::from_secs(4),
        "stdout drain waited for the grandchild:\n{output}"
    );
    assert_process_gone(pids[1], "the external hook output-drain timeout");
    assert_marker_never_written(&marker, ready_at, "the output-drain timeout");
    let _ = fs::remove_dir_all(&home);
}

#[test]
fn raw_cli_external_hook_stdin_holder_is_killed() {
    let home = temp_shell_home("external-hook-stdin-holder");
    let marker = home.join("marker");
    let pid_file = home.join("pids");
    let body = format!(
        "#!/bin/sh\n# cosh-hook: stdin-holder-hook\n# match-commands: printf\n# timeout: {HOOK_TIMEOUT_MS}ms\nexec 3<&0\n(sleep {MARKER_DELAY_SECS}; : > '{}') <&3 >/dev/null 2>&1 &\necho $$ $! > '{}'\nexit 0\n",
        marker.display(),
        pid_file.display()
    );
    install_user_hook(&home, "stdin_holder.sh", &body);

    let command = large_hook_input_command();
    let (session, session_started) = spawn_hook_session(&home, &command);
    session_started.recv().expect("raw CLI session to start");
    let pids = wait_for_pids(&pid_file, 2);
    let ready_at = std::time::Instant::now();
    let output = session.join().expect("join raw CLI hook session");
    let pids = pids.unwrap_or_else(|| panic!("hook did not record PIDs before timeout:\n{output}"));
    let _cleanup = HookPidCleanup(pids.clone());

    assert!(
        ready_at.elapsed() < Duration::from_secs(4),
        "stdin delivery waited for the grandchild:\n{output}"
    );
    assert_process_gone(pids[1], "the external hook stdin timeout");
    assert_marker_never_written(&marker, ready_at, "the stdin timeout");
    let _ = fs::remove_dir_all(&home);
}
