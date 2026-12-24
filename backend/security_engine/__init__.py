"""Moteur de sécurité : sept modules indépendants, sans dépendance vers la passerelle.

Chaque module reçoit un appel ou un texte et renvoie des constats (``Finding``). ``risk`` les
additionne et en tire une décision. Limites : SECURITY_DESIGN.md §5. Mesures : TESTING.md.
"""

VERSION = "1.0.0"
