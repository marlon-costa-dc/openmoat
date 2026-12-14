use super::*;
use crate::home::Home;

#[test]
fn interruption_restores_old_bytes_and_absence_before_releasing_readers() {
    let root = tempfile::tempdir().unwrap();
    let home = Home::at(root.path().to_owned());
    let policy = home.policy_path();
    let lock = home.lock_path();
    write_private(&policy, b"old").unwrap();
    let paths = [policy.clone(), lock.clone()];
    {
        let mut tx = Publication::begin(&home, &paths).unwrap();
        tx.write(&policy, b"new").unwrap();
        tx.write(&lock, b"lock").unwrap();
        assert!(read(&home).is_err());
    }
    assert!(read(&home).is_err());
    assert!(Publication::recover(&home, &[lock.clone(), policy.clone()]).is_err());
    Publication::recover(&home, &paths).unwrap();
    assert_eq!(fs::read(&policy).unwrap(), b"old");
    assert!(!lock.exists());
    let reader = read(&home).unwrap();
    assert!(Publication::begin(&home, &paths).is_err());
    drop(reader);
    let mut tx = Publication::begin(&home, &paths).unwrap();
    tx.write(&policy, b"new").unwrap();
    tx.commit().unwrap();
    Publication::recover(&home, &paths).unwrap();
    assert_eq!(fs::read(policy).unwrap(), b"new");
}

#[test]
fn recovery_never_overwrites_a_concurrent_change() {
    let root = tempfile::tempdir().unwrap();
    let home = Home::at(root.path().to_owned());
    let paths = [home.policy_path(), home.lock_path()];
    let mut tx = Publication::begin(&home, &paths).unwrap();
    for path in &paths {
        tx.write(path, b"planned").unwrap();
    }
    write_private(&paths[0], b"other").unwrap();
    assert!(tx.commit().is_err());
    assert!(Publication::recover(&home, &paths).is_err());
    assert_eq!(fs::read(&paths[0]).unwrap(), b"other");
    assert_eq!(fs::read(&paths[1]).unwrap(), b"planned");
}
