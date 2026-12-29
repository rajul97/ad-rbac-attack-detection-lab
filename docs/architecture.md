# Architecture

A small company called lab.local in one Active Directory forest, with one domain controller,
one workstation, and Splunk on the host collecting the logs.

## Network and machines

```mermaid
flowchart LR
    subgraph HostOnly["Host-only network 192.168.56.0/24 (no internet)"]
        DC[DC01 192.168.56.10<br/>Windows Server 2022<br/>AD DS + DNS]
        PC[PC01 192.168.56.20<br/>Windows 11 Enterprise]
    end
    HOST[Host PC<br/>Splunk Enterprise<br/>index win, receiver 9997]
    DC -- Universal Forwarder --> HOST
    PC -- Universal Forwarder --> HOST
    PC -- domain member --> DC
```

## Tiering and OUs

```mermaid
flowchart TD
    Root[lab.local]
    Root --> T0[OU Tier0<br/>Domain admins]
    Root --> T1[OU Tier1<br/>Server admins]
    Root --> T2[OU Tier2<br/>Helpdesk, Desktop]
    Root --> Staff[OU Staff]
    Staff --> HR[OU HR]
    Staff --> Fin[OU Finance]
    Staff --> Sales[OU Sales]
    Staff --> IT[OU IT]
    Root --> SA[OU ServiceAccounts]
    Root --> WS[OU Workstations]
    Root --> GRP[OU Groups]
    Root --> DIS[OU Disabled Users]
```

## AGDLP permission model

Users go in role groups (GG_). Role groups go in permission groups (DL_). Permissions are set
only on the DL_ groups. This keeps access tidy and easy to review.

```mermaid
flowchart LR
    U[User account] --> GG[GG_ role group]
    GG --> DL[DL_ permission group]
    DL --> R[Permission on a folder, OU or right]
```

## The planted weakness and the attack path

```mermaid
flowchart LR
    HD[Helpdesk user] -->|write member right, planted bug| SA[GG_Server_Admin]
    SA --> SRV[Server admin rights on DC01]
    HD -. password spray, encoded PowerShell, ticket requests .-> DC[DC01]
```
