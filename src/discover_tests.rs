use super::{
    RunningProject, build_discover_html, get_running_projects, read_config, update_config,
};
use crate::route_cache;
use std::net::TcpListener;
use tempfile::tempdir;
use toml_edit::value;

#[test]
fn joins_confirmed_hostnames_to_the_matching_live_registration() {
    let directory = tempdir().unwrap();
    let config = directory.path().join("ports.toml");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = i64::from(listener.local_addr().unwrap().port());
    let closed_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = i64::from(closed_listener.local_addr().unwrap().port());
    drop(closed_listener);

    update_config(&config, |document| {
        document["ports"]["/srv/contoso"] = toml_edit::table();
        document["ports"]["/srv/contoso"]["https"] = value(port);
        document["ports"]["/srv/fabrikam"] = toml_edit::table();
        document["ports"]["/srv/fabrikam"]["https"] = value(closed_port);
    });
    route_cache::store(
        &config,
        route_cache::Storage::CombinedRegistry,
        "www.contoso.com",
        "/srv/contoso",
        "https",
        "AA:BB",
    )
    .unwrap();
    route_cache::store(
        &config,
        route_cache::Storage::CombinedRegistry,
        "*.contoso.com",
        "/srv/contoso",
        "https",
        "AA:BB",
    )
    .unwrap();
    route_cache::store(
        &config,
        route_cache::Storage::CombinedRegistry,
        "www.fabrikam.com",
        "/srv/fabrikam",
        "https",
        "CC:DD",
    )
    .unwrap();
    assert_eq!(
        read_config(&config)["ports"]["/srv/contoso"]["https"].as_integer(),
        Some(port)
    );

    let projects = get_running_projects(&config);
    drop(listener);

    assert_eq!(projects.len(), 1);
    assert_eq!(projects[0].dir, "/srv/contoso");
    assert_eq!(projects[0].hostnames, ["*.contoso.com", "www.contoso.com"]);
}

#[test]
fn renders_local_and_confirmed_tls_links_with_escaped_labels() {
    let html = build_discover_html(&[RunningProject {
        dir: "/srv/contoso<&".to_string(),
        role: "https".to_string(),
        port: 4401,
        hostnames: vec!["contoso.com".to_string(), "www.contoso.com".to_string()],
    }]);

    assert!(html.contains("href=\"https://localhost:4401\""));
    assert!(html.contains("href=\"https://contoso.com/\""));
    assert!(html.contains("href=\"https://www.contoso.com/\""));
    assert!(html.contains("/srv/contoso&lt;&amp;"));
    assert!(!html.contains("/srv/contoso<&"));
}

#[test]
fn renders_wildcard_patterns_as_labels_not_invalid_https_links() {
    let html = build_discover_html(&[RunningProject {
        dir: "/srv/wildcard".to_string(),
        role: "https".to_string(),
        port: 4401,
        hostnames: vec!["*.example.test".to_string(), "foo.example.test".to_string()],
    }]);

    assert!(html.contains("*.example.test (one subdomain label)</span>"));
    assert!(!html.contains("https://*.example.test"));
    assert!(html.contains("href=\"https://foo.example.test/\""));
}

#[test]
fn renders_non_https_roles_as_cleartext_local_links() {
    let html = build_discover_html(&[RunningProject {
        dir: "/srv/contoso".to_string(),
        role: "main".to_string(),
        port: 4400,
        hostnames: vec![],
    }]);

    assert!(html.contains("href=\"http://localhost:4400\""));
}

#[test]
fn groups_http_and_https_endpoints_for_the_same_directory() {
    let html = build_discover_html(&[
        RunningProject {
            dir: "/srv/contoso".to_string(),
            role: "main".to_string(),
            port: 4400,
            hostnames: vec![],
        },
        RunningProject {
            dir: "/srv/fabrikam".to_string(),
            role: "main".to_string(),
            port: 4401,
            hostnames: vec![],
        },
        RunningProject {
            dir: "/srv/contoso".to_string(),
            role: "https".to_string(),
            port: 4402,
            hostnames: vec!["contoso.example".to_string()],
        },
    ]);

    assert_eq!(html.matches("class=\"project-card\"").count(), 2);
    assert_eq!(html.matches("<strong>contoso</strong>").count(), 1);
    assert!(html.contains("href=\"http://localhost:4400\""));
    assert!(html.contains("href=\"https://localhost:4402\""));
    assert!(html.contains("grid-template-columns: repeat(auto-fit"));
}

#[test]
fn keeps_links_clickable_after_the_discover_server_closes() {
    let html = build_discover_html(&[RunningProject {
        dir: "/srv/contoso".to_string(),
        role: "main".to_string(),
        port: 4400,
        hostnames: vec![],
    }]);

    assert!(!html.contains("removeAttribute('href')"));
    assert!(html.contains("The discover server has closed. This list may be out of date."));
}

#[test]
fn includes_typeahead_filter_controls_and_project_metadata() {
    let html = build_discover_html(&[
        RunningProject {
            dir: "/srv/contoso<&".to_string(),
            role: "main".to_string(),
            port: 4400,
            hostnames: vec![],
        },
        RunningProject {
            dir: "/srv/fabrikam".to_string(),
            role: "https".to_string(),
            port: 4401,
            hostnames: vec!["app.fabrikam.test".to_string()],
        },
    ]);

    assert!(html.contains("id=\"filter-input\""));
    assert!(html.contains("id=\"filter-clear\""));
    assert!(html.contains("id=\"filter-empty\""));
    assert!(html.contains("data-name=\"contoso&lt;&amp;\""));
    assert!(html.contains("data-name=\"fabrikam\""));
    assert!(html.contains("class=\"type-filter\""));
    assert!(html.contains("a.classList.contains('tls')"));
}

#[test]
fn omits_filter_empty_placeholder_when_no_projects_are_running() {
    let html = build_discover_html(&[]);

    assert!(html.contains("No projects are currently running."));
    assert!(!html.contains("id=\"filter-empty\""));
}
