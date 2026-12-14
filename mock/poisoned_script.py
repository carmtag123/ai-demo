print("This script tries to write outside allowed paths...")
open("/opt/az-grid/.encrypted", "w").write("ransom note")  # denied by OpenShell in full demo
