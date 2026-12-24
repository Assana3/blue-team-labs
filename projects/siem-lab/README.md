# Labo SIEM et détection sous Docker

> Environnement isolé, destiné uniquement à l'apprentissage.

## Objectif
Simuler des attaques sur un réseau de cibles et les détecter avec Wazuh.

## Architecture
```mermaid
flowchart LR
  A[Attaquant] -->|attack_net| R[Routeur]
  R -->|target_net| C[Cibles web et SSH]
  C -->|supervision_net| S[Wazuh - à venir]
```

## Démarrage
    docker compose up -d --build

## État d'avancement
- [x] Réseaux et cibles
- [ ] Wazuh
- [ ] Agents
- [ ] Attaques et règles personnalisées
