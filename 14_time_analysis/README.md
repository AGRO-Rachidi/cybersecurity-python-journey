# Analyseur temporel de logs

Cet outil lit les timestamps présents dans un fichier de logs et les organise selon différents repères temporels. Il permet de voir les heures les plus actives, les jours les plus utilisés, ainsi que les événements qui ont lieu la nuit ou hors des heures ouvrables.

Je peux ensuite repérer plus facilement si une activité semble normale ou inhabituelle en fonction de son moment d'apparition.

## Pré-requis

Aucune bibliothèque externe n'est nécessaire : seul le Python standard est utilisé.

## Utilisation

```bash
python3 time_analyzer.py <logfile>
```

Exemple :

```bash
python3 time_analyzer.py auth.log
```

## Formats de date reconnus

- `2026-10-22 18:10:01` et `2026-10-22T18:10:01` (journaux Linux récents)
- `22/Oct/2026:18:10:01` (Apache, Nginx)
- `Oct 22 18:10:01` (ancien syslog). L'année n'y est pas écrite : l'outil prend l'année en cours, ou la précédente si la date serait dans le futur.

## Analyse effectuée

### Répartition par heure

L'outil regroupe les événements selon l'heure comprise entre 00h et 23h. Cela permet de savoir quelles heures concentrent le plus d'activité.

### Répartition par jour de la semaine

Les timestamps sont associés à leur jour : lundi, mardi, mercredi, jeudi, vendredi, samedi ou dimanche. On peut ainsi voir si les événements sont plutôt concentrés en semaine ou le week-end.

### Activité nocturne

Une activité est considérée comme nocturne lorsqu'elle a lieu entre 22h inclus et 6h exclu. L'outil affiche le nombre d'événements nocturnes ainsi que leur pourcentage.

### Activité hors heures ouvrables

Un événement est compté hors heures ouvrables s'il a lieu avant 8h, à partir de 19h ou pendant le week-end.

Si l'activité nocturne ou hors heures dépasse un seuil important, l'outil affiche un avertissement. Les seuils sont utilisés uniquement pour attirer l'attention sur certains résultats ; ils ne prouvent pas qu'il s'agit d'une attaque.

## Exemple de sortie

```text
=== Time Analysis: auth.log ===
Total timestamps: 4
Range: 2026-12-05 03:12:01 → 2026-12-07 09:40:00

=== Activity by Hour ===
03h              3 ( 75.0%) █████████████████████████████████████
09h              1 ( 25.0%) ████████████

=== Activity by Day of Week ===
Monday           1 ( 25.0%) ████████████
Saturday         3 ( 75.0%) █████████████████████████████████████

=== Night Activity (22h-6h) ===
3 events (75.0%)

=== Off-Hours Activity (before 8h, from 19h, or weekend) ===
3 events (75.0%)
⚠️ HIGH off-hours activity
```

Ici, les trois échecs de connexion ont lieu un samedi à 3h du matin, d'où l'avertissement.

## Ce que j'ai appris

J'ai appris à convertir des chaînes contenant une date ou une heure en objets `datetime`, puis à utiliser ces objets pour réaliser des regroupements. J'ai également compris que les résultats horaires deviennent plus clairs lorsqu'ils sont accompagnés de pourcentages.

Construire cet outil m'a aussi montré qu'une heure ou un jour inhabituel ne suffit pas à lui seul pour identifier une attaque. C'est un indice à vérifier avec d'autres éléments des logs.
