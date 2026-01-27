# FS-AD-ACL Sync (student-style)

Script en PowerShell que **sincroniza un árbol de carpetas** con **OUs y grupos en Active Directory** y aplica **ACLs NTFS** básicas.

La idea es poder lanzarlo varias veces y que haga “automantenimiento”:
- Si una carpeta se renombra, el script intenta **renombrar/mover** los objetos de AD.
- Si una carpeta desaparece, los objetos gestionados se mueven a una OU de **Stale** (cuarentena).
- Repara permisos (ACL) re-aplicando las reglas para los grupos generados.

> Nota: Está hecho “estilo estudiante” (simple y directo), pero está pensado para funcionar.

---

## Qué hace

Dado:
- `BasePath` (ruta del share o carpeta raíz)
- `MaxDepth` (profundidad máxima)

Genera/asegura:

### 1) OUs
- Para cada carpeta con `depth < MaxDepth`, crea una OU que refleja el árbol.
- Para el `BasePath` crea una OU “Root” bajo `BaseOU`.

### 2) Grupos por carpeta
- Si `depth < MaxDepth`: crea 2 grupos en la OU de la carpeta:
  - `R` (Read)
  - `X` (Execute / Traverse - aproximación sencilla)
- Si `depth == MaxDepth`: crea 2 grupos separados en OUs distintas:
  - `R` en `OU=Leaf_Read_Groups`
  - `W` en `OU=Leaf_Write_Groups`

### 3) ACL NTFS
Aplica en cada carpeta:
- `SYSTEM` FullControl
- `$AdminIdentity` FullControl (por defecto “Domain Admins”)
- Grupo `R`: `ReadAndExecute`
- Grupo `W`: `Modify` (solo nivel final)
- Grupo `X`: `Traverse/Execute` (simple)

### 4) Automantenimiento / Stale
Para objetos de AD gestionados que ya no correspondan a ninguna carpeta encontrada:
- Se mueven a `OU=Stale` (no se borran).

---

## Requisitos

- Windows con **RSAT** instalado (Active Directory tools).
- Módulo PowerShell:
  - `ActiveDirectory`
- Permisos en AD para:
  - crear OUs
  - crear/mover/renombrar grupos
  - mover objetos a OU Stale
- Permisos NTFS para:
  - leer y escribir ACL en las carpetas objetivo

---

## Instalación

1) Clona el repo y entra:
```powershell
git clone <tu-repo>
cd <tu-repo>
