// Differential oracle: pinned taudit GHA parser plus the two permission rules PRISM ports.
use taudit_core::graph::*;
use taudit_core::ports::PipelineParser;
use taudit_core::rules::{no_workflow_level_permissions_block, over_privileged_identity};

fn main() {
    let path = std::env::args().nth(1).expect("path");
    let content = std::fs::read_to_string(&path).expect("read");
    let source = PipelineSource { file: path.clone(), repo: None, git_ref: None, commit_sha: None };
    let out = match taudit_parse_gha::GhaParser.parse(&content, &source) {
        Err(e) => serde_json::json!({"error": e.to_string()}),
        Ok(graph) => {
            let identities: Vec<_> = graph
                .nodes_of_kind(NodeKind::Identity)
                .map(|n| serde_json::json!({
                    "name": n.name,
                    "permissions": n.metadata.get(META_PERMISSIONS),
                    "scope": n.metadata.get(META_IDENTITY_SCOPE),
                    "implicit": n.metadata.get(META_IMPLICIT),
                }))
                .collect();
            let mut findings: Vec<_> = over_privileged_identity(&graph);
            findings.extend(no_workflow_level_permissions_block(&graph));
            let findings: Vec<_> = findings
                .iter()
                .map(|f| serde_json::json!({
                    "category": f.category,
                    "severity": f.severity,
                    "identity": f.nodes_involved.first().and_then(|id| graph.node(*id)).map(|n| n.name.clone()),
                    "message": f.message,
                }))
                .collect();
            serde_json::json!({
                "partial": format!("{:?}", graph.completeness),
                "gaps": graph.completeness_gaps.iter().map(|g| format!("{g:?}")).collect::<Vec<_>>(),
                "identities": identities,
                "findings": findings,
            })
        }
    };
    println!("{out}");
}
