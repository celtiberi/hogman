# syntax=docker/dockerfile:1
FROM golang:1.27-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS build
WORKDIR /src
ENV GOFLAGS="-tags=ts_omit_peerapiserver,ts_omit_peerapiclient,ts_omit_webclient,ts_omit_ssh,ts_omit_drive,ts_omit_taildrop,ts_omit_aws,ts_omit_bird,ts_omit_kube,ts_omit_synology,ts_omit_tap,ts_omit_tpm,ts_omit_dbus,ts_omit_networkmanager,ts_omit_resolved,ts_omit_linuxdnsfight,ts_omit_syspolicy,ts_omit_systray,ts_omit_desktop_sessions,ts_omit_webbrowser,ts_omit_androidbin,ts_omit_androiddns,ts_omit_flashappliance,ts_omit_appconnectors,ts_omit_advertiseexitnode,ts_omit_advertiseroutes,ts_omit_useexitnode,ts_omit_useroutes,ts_omit_outboundproxy,ts_omit_useproxy,ts_omit_relayserver,ts_omit_wakeonlan,ts_omit_capture,ts_omit_c2n,ts_omit_clientupdate,ts_omit_completion,ts_omit_completion_scripts,ts_omit_qrcodes,ts_omit_doctor,ts_omit_portlist,ts_omit_portmapper,ts_omit_debugportmapper,ts_omit_captiveportal,ts_omit_osrouter,ts_omit_iptables,ts_omit_logtail,ts_omit_syslog,ts_omit_sdnotify,ts_omit_netlog,ts_omit_clientmetrics,ts_omit_usermetrics,ts_omit_runtimemetrics,ts_omit_tundevstats,ts_omit_linkspeed,ts_omit_cliconndiag,ts_omit_debug,ts_omit_debugeventbus,ts_omit_favorites,ts_omit_hujsonconf,ts_omit_identityfederation,ts_omit_oauthkey,ts_omit_remoteconfig,ts_omit_serviceclientprefs,ts_omit_posture,ts_omit_tailnetlock,ts_omit_ace,ts_omit_cloud,ts_omit_conn25,ts_omit_routecheck -trimpath"
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . ./
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 go vet ./... && CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -ldflags="-s -w" -o /registrar .

FROM alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates
COPY --from=build /registrar /usr/local/bin/registrar
USER 65532:65532
ENTRYPOINT ["registrar"]
CMD ["serve"]
