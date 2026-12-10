# SOVECA Deployment & CI/CD Templates

All templates execute **SOVECA** strictly locally inside your own CI runner, container host, or shared PHP hosting account with zero external SaaS dependencies.

| Target Environment | File | Highlights |
| --- | --- | --- |
| **OCI / Docker / Podman** | [Containerfile](https://github.com/WPreier/SOVECA/blob/main/deploy/Containerfile) | Multi-stage Rust 1.87 build, non-root `65532:65532` runtime |
| **GitHub Actions** | [soveca-cra-gate.yml](https://github.com/WPreier/SOVECA/blob/main/deploy/github-actions/soveca-cra-gate.yml) | Deterministic `SOURCE_DATE_EPOCH` run, strict BSI TR-03183-2 validation, artifact bundle |
| **GitLab CI** | [.gitlab-ci.soveca.yml](https://github.com/WPreier/SOVECA/blob/main/deploy/gitlab-ci/.gitlab-ci.soveca.yml) | Air-gapped capable compliance gate + `.well-known` publication |
| **Forgejo / Woodpecker CI** | [.woodpecker.soveca.yml](https://github.com/WPreier/SOVECA/blob/main/deploy/forgejo-woodpecker/.woodpecker.soveca.yml) | Lightweight self-hosted forge pipeline |
| **Shared / Managed Webhosting** | [soveca-cron-check.sh](https://github.com/WPreier/SOVECA/blob/main/deploy/shared-hosting/soveca-cron-check.sh) | Rootless SSH / Cron execution without Docker |
