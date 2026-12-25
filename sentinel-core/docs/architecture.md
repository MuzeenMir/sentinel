# Architecture

## A node

```
auditd or exec-tap -> node-collector -> Redis stream -> node-consumer -> alerts
                                                    \-> chain-worker  -> attack chains
alerts -> alert-notifier -> Slack, email, webhook, SIEM, tickets
console -> api-gateway -> policy-orchestrator -> node-responder -> host
```

Default `docker compose` services: `postgres`, `redis`, `db-migrate`,
`auth-service`, `api-gateway`, `alert-service`, `alert-notifier`,
`policy-orchestrator`, `enforcement-reaper`, `node-responder`,
`node-collector`, `node-consumer`, `chain-worker`, `llm-gateway`,
`triage-worker`, `admin-console`.

Only the console (3000) and API (8080) are published, on 127.0.0.1 by default.

- [Attack chains](attack-chains.md)
- [Containment](enforcement.md)

`llm-gateway` explains and proposes; it never enforces. It works with the
Anthropic API or a model on the host, and reports inference disabled without
either.

## Legacy, not part of a node

| Profile | Services |
|---|---|
| `full` | Kafka, Zookeeper, data-collector, Elasticsearch, Kibana, drl-engine, xai-service, compliance-engine, hids-agent, hardening-service, ai-engine, Flink jobs, Prometheus, Grafana |
| `xdp` | xdp-collector (privileged), Kafka |

Other profiles: `exec-tap` (sensor), `local-llm` (model), `observability` (Tempo).
