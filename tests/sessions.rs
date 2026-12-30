use std::{
    fs::{create_dir_all, remove_dir_all},
    path::{Path, PathBuf},
};

use trace::{logout_local, user_id_to_crypto_store_path, Session, SessionsFile};

/// Creates an empty data directory for use by a single test. `name` must be unique per test, since tests run in parallel.
fn fresh_data_dir(name: &str) -> PathBuf {
    let data_dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if data_dir.exists() {
        remove_dir_all(&data_dir).unwrap();
    }
    create_dir_all(&data_dir).unwrap();
    data_dir
}

/// Adds a fake session, with an empty crypto store, for each of the given user IDs.
fn sessions_file_with_users(data_dir: &Path, user_ids: &[&str]) -> SessionsFile {
    let mut sessions_file = SessionsFile::open(data_dir.join("sessions.json"));
    for user_id in user_ids {
        sessions_file
            .new_session(Session {
                user_id: user_id.to_string(),
                device_id: String::from("DEVICE"),
                access_token: String::from("token"),
                refresh_token: None,
            })
            .unwrap();
        create_dir_all(data_dir.join(user_id_to_crypto_store_path(user_id))).unwrap();
    }
    sessions_file
}

fn assert_logout_removes_only_alice(test_name: &str, alice_as_input: &str) {
    let data_dir = fresh_data_dir(test_name);
    let mut sessions_file =
        sessions_file_with_users(&data_dir, &["@alice:example.com", "@bob:example.com"]);
    let store_path = data_dir.join(user_id_to_crypto_store_path(alice_as_input));

    logout_local(alice_as_input, &mut sessions_file, &store_path).unwrap();

    assert!(!store_path.exists());
    assert!(data_dir
        .join(user_id_to_crypto_store_path("@bob:example.com"))
        .exists());
    let reopened_sessions_file = SessionsFile::open(data_dir.join("sessions.json"));
    assert!(reopened_sessions_file.get("@alice:example.com").is_err());
    assert!(reopened_sessions_file.get("@bob:example.com").is_ok());
}

#[test]
fn logout_local_with_at_sign() {
    assert_logout_removes_only_alice("logout_local_with_at_sign", "@alice:example.com");
}

#[test]
fn logout_local_without_at_sign() {
    assert_logout_removes_only_alice("logout_local_without_at_sign", "alice:example.com");
}
