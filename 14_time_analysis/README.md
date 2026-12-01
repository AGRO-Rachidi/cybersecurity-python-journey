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

## Analyse effectuée

### Répartition par heure

L'outil regroupe les événements selon l'heure comprise entre 00h et 23h. Cela permet de savoir quelles heures concentrent le plus d'activité.

### Répartition par jour de la semaine

Les timestamps sont associés à leur jour : lundi, mardi, mercredi, jeudi, vendredi, samedi ou dimanche. On peut ainsi voir si les événements sont plutôt concentrés en semaine ou le week-end.

### Activité nocturne

Une activité est considérée comme nocturne lorsqu'elle a lieu entre 22h inclus et 6h exclu. L'outil affiche le nombre d'événements nocturnes ainsi que leur pourcentage.

### Activité hors heures ouvrables

Les heures ouvrables sont considérées comme allant de 8h à 18h. Les événements avant 8h, après 18h ou pendant le week-end peuvent être signalés comme hors heures ouvrables.

Si l'activité nocturne ou hors heures dépasse un seuil important, l'outil affiche un avertissement. Les seuils sont utilisés uniquement pour attirer l'attention sur certains résultats ; ils ne prouvent pas qu'il s'agit d'une attaque.

## Exemple de sortie

```text
=== Analyse temporelle ===
Fichier : test_activity.log
Timestamps trouvés : 10

Répartition par heure :
  18h : 4 événements
  17h : 3 événements
  15h : 2 événements
  09h : 1 événement

Répartition par jour :
  lundi : 3 événements
  mardi : 2 événements
  mercredi : 2 événements
  jeudi : 1 événement
  vendredi : 1 événement
  samedi : 1 événement

Activité nocturne (22h-6h) : 0 événements (0.0%)
Activité hors heures ouvrables : 0 événements (0.0%)

Résultat : aucune activité nocturne ou hors heures ouvrables détectée.
```

Les logs de test sont principalement situés à 18h, donc les résultats affichent 0% d'activité hors heures ouvrables. Pour tester l'avertissement, je peux créer un fichier contenant des logs à 3h du matin :

```text
2026-11-30 03:15:22 Failed password for admin
2026-11-30 03:18:47 Accepted password for user
2026-11-30 03:42:10 Connection closed
```

## Ce que j'ai appris

J'ai appris à convertir des chaînes contenant une date ou une heure en objets `datetime`, puis à utiliser ces objets pour réaliser des regroupements. J'ai également compris que les résultats horaires deviennent plus clairs lorsqu'ils sont accompagnés de pourcentages.

Construire cet outil m'a aussi montré qu'une heure ou un jour inhabituel ne suffit pas à lui seul pour identifier une attaque. C'est un indice à vérifier avec d'autres éléments des logs.
