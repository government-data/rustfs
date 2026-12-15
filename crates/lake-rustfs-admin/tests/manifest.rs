//! The module's `module.yaml`, parsed by quality-sdk's `module-manifest`:
//! the manifest an installation's agent reads from the package.

use module_manifest::{Manifest, Strategy};

fn manifest() -> Manifest {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../module.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    Manifest::parse(&text).unwrap()
}

#[test]
fn module_yaml_is_a_valid_manifest() {
    let m = manifest();
    assert_eq!(m.name, "lake-rustfs");
    assert!(m.requires.capabilities.is_empty());
}

#[test]
fn it_provides_the_lake_with_lake_admin_1() {
    let m = manifest();
    let lake = &m.provides.capabilities;
    assert_eq!(lake.len(), 1);
    assert_eq!((lake[0].name.as_str(), lake[0].version), ("lake", 1));
    for protocol in ["s3", "iceberg-rest", "sts", "mtls-gate", "lake-admin/1"] {
        assert!(
            lake[0].protocols.iter().any(|p| p == protocol),
            "{protocol}"
        );
    }
}

#[test]
fn its_files_on_a_lake_machine_belong_to_uid_10001() {
    let m = manifest();
    assert_eq!(m.secrets.uid, 10001);
}

#[test]
fn the_console_is_routed_through_the_lake_machine_s_gate() {
    let m = manifest();
    let route = m.route.clone().unwrap();
    assert_eq!(
        (route.path.as_str(), route.service.as_str(), route.port),
        ("/rustfs", "gate", 443)
    );
    assert!(route.via_gate());
    let role = module_manifest::gate_role(&route, m.topology.as_ref()).unwrap();
    assert_eq!(role.name, "lake");
    assert_eq!(m.auth, Some(module_manifest::Auth::Oidc));
}

#[test]
fn whoever_may_use_the_console_sees_it_and_gets_rustfs_s_own_policies() {
    let m = manifest();
    let menu = m.menu.clone().unwrap();
    assert_eq!(menu.requires.as_deref(), Some("lake-rustfs:UseConsole"));
    let paths = menu.paths(m.route.as_ref().unwrap());
    // The entry starts the sign-in with Government Data, in both languages.
    assert_eq!(paths.en, "/rustfs/admin/v3/oidc/authorize/default");
    assert_eq!(paths.es, paths.en);
    assert_eq!(menu.icon.as_deref(), Some("icon.svg"));
    let people = m.oidc.as_ref().unwrap().people.as_ref().unwrap();
    assert_eq!(
        people.redirect_paths,
        ["/rustfs/admin/v3/oidc/callback/default"]
    );
    let claim = people.role_claim.as_ref().unwrap();
    assert_eq!(claim.name, "rustfs_policy");
    assert_eq!(claim.values["readonly"], "lake-rustfs:UseConsole");
    assert_eq!(claim.values["consoleAdmin"], "lake-rustfs:Administer");
    for r in &m.topology.as_ref().unwrap().roles {
        let names: Vec<_> = r.secrets.iter().map(|s| s.name()).collect();
        assert_eq!(names, ["oidc-people-secret"], "{}", r.name);
    }
    assert!(m.secrets.generate.is_empty());
}

#[test]
fn rustfs_data_is_critical() {
    let m = manifest();
    let critical = m.data.critical();
    assert_eq!(critical.volumes.len(), 1);
    assert_eq!(critical.volumes[0].service, "rustfs");
    assert_eq!(m.health.services, ["rustfs", "gate", "admin"]);
}

#[test]
fn rustfs_data_is_backed_up_by_the_replica_not_copied() {
    let m = manifest();
    let replicated: Vec<_> = m.data.replicated().map(|v| v.name.as_str()).collect();
    assert_eq!(replicated, ["rustfs-data"]);
    assert!(m.data.dumped().volumes.is_empty());
}

#[test]
fn the_lake_and_its_replica_each_run_rustfs_its_gate_and_the_adapter() {
    let m = manifest();
    let roles = &m.topology.as_ref().unwrap().roles;
    let names: Vec<&str> = roles.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["lake", "lake-replica"]);
    for r in roles {
        assert_eq!(r.services, ["rustfs", "gate", "admin"], "{}", r.name);
        assert_eq!(r.strategy, Strategy::All, "{}", r.name);
    }
}

#[test]
fn the_adapter_is_on_the_machines_one_port() {
    let m = manifest();
    let props = &m.provides.capabilities[0].properties;
    assert_eq!(props["lake-admin-port"], 443);
}

#[test]
fn it_serves_stores_and_keeps_its_own_admin_user() {
    let m = manifest();
    let props = &m.provides.capabilities[0].properties;
    assert_eq!(
        props[contracts::lake_admin::properties::STORES],
        "supported"
    );
    assert_eq!(props[contracts::lake_admin::properties::ADMIN_USER], "own");
}
