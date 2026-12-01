# Scanner de réseau local

Cet outil cherche les hôtes actifs sur un sous-réseau local en testant plusieurs ports TCP, puis en utilisant le ping pour les hôtes qui n'ont pas répondu au scan TCP. Il m'aide à observer quels appareils semblent présents sur mon propre réseau.

## Avertissement légal

**À utiliser uniquement sur votre propre réseau local, que vous possédez ou pour lequel vous avez une autorisation écrite.** Scanner un réseau qui ne vous appartient pas peut être illégal. En France, l'article 323-1 du Code pénal prévoit jusqu'à 3 ans de prison et 100 000 € d'amende pour l'accès ou le maintien frauduleux dans un système de traitement automatisé de données. Vérifiez toujours les règles applicables et obtenez l'autorisation avant tout scan.

## Pré-requis

- Aucune bibliothèque Python externe : seul le Python standard est utilisé.
- La commande système `ping` doit être disponible.

## Utilisation

```bash
python3 network_scanner.py <network> [--no-ping]
```

Exemple sur un petit sous-réseau privé que vous êtes autorisé à tester :

```bash
python3 network_scanner.py 192.168.1.0/29
```

## Fonctionnement

Le scanner commence par tester en parallèle les ports TCP 22, 80, 443 et 8080 sur les adresses du sous-réseau. Cette étape asynchrone est rapide : une réponse sur l'un de ces ports indique que l'hôte est actif.

Ensuite, le scanner essaie le ping pour les adresses qui n'ont pas répondu au scan TCP. Le ping est plus lent, mais peut repérer des hôtes qui n'ont aucun de ces ports ouverts. Certains appareils ou pare-feu peuvent toutefois bloquer les pings.

## Désactiver le ping

L'option `--no-ping` désactive cette deuxième étape :

```bash
python3 network_scanner.py 192.168.1.0/29 --no-ping
```

Le scan est alors plus rapide, mais les hôtes qui n'ont aucun des ports TCP testés ouvert ne seront pas repérés.

## Exemple de sortie

```text
=== Scanner de réseau local ===
Réseau analysé : 192.168.1.0/29
Ports TCP testés : 22, 80, 443, 8080

Hôtes actifs trouvés :
- 192.168.1.1 — TCP 80 ouvert
- 192.168.1.3 — ping
- 192.168.1.5 — TCP 22 ouvert

Scan terminé : 3 hôte(s) actif(s).
```

## Ce que j'ai appris

J'ai appris à utiliser `ipaddress` pour parcourir les adresses d'un sous-réseau, `asyncio` pour tester plusieurs connexions TCP sans les attendre une par une, et `subprocess` pour lancer la commande ping du système.

J'ai aussi compris pourquoi combiner plusieurs méthodes de détection est utile : un port TCP ouvert et une réponse au ping sont deux indices différents, et chaque méthode peut manquer certains appareils.

## Limites

Un hôte qui n'a aucun des ports TCP testés ouverts et qui ne répond pas au ping reste invisible. Les pare-feu et les réglages des appareils influencent les résultats. Le scanner n'est jamais parfait : une absence de réponse ne prouve pas qu'un appareil est absent.
