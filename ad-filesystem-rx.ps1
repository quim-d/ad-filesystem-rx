<#
FS-AD-ACL Sync (simple student version)

- Escanea un árbol de carpetas desde $BasePath hasta $MaxDepth
- Crea OUs (hasta MaxDepth-1) que reflejan el árbol
- Crea grupos por carpeta:
    * depth < MaxDepth  -> R y X (en la OU de la carpeta)
    * depth = MaxDepth  -> R (en OU Leaf_Read_Groups) y W (en OU Leaf_Write_Groups)
- Aplica ACL NTFS básicas
- "Automantenimiento": si una carpeta desaparece, mueve sus objetos a OU Stale
- Renombres: se detectan por un ID estable guardado en un fichero .admeta.json dentro de la carpeta

Requisitos:
- RSAT + módulo ActiveDirectory
- Permisos para crear/mover/renombrar OUs y grupos
- Permisos NTFS para leer/escribir ACL del árbol
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$BasePath,

    [Parameter(Mandatory = $true)]
    [string]$BaseOU,  # Ej: "OU=FS,DC=empresa,DC=local"

    [int]$MaxDepth = 3,

    [string]$Tag = "FSACL",

    [string]$LeafReadOUName = "Leaf_Read_Groups",
    [string]$LeafWriteOUName = "Leaf_Write_Groups",
    [string]$StaleOUName = "Stale",

    [string]$GroupPrefix = "DLG_FS_",

    [string]$AdminIdentity = "Domain Admins",

    [switch]$Apply
)

# -------------------------
# Helpers
# -------------------------

function Say([string]$msg) {
    if ($Apply) { Write-Host "[APPLY] $msg" }
    else        { Write-Host "[DRY ] $msg" }
}

function Ensure-ModuleAD {
    try {
        Import-Module ActiveDirectory -ErrorAction Stop | Out-Null
    } catch {
        throw "No se pudo cargar el módulo ActiveDirectory. Instala RSAT (AD DS tools) y vuelve a ejecutar."
    }
}

function Sanitize-Name([string]$s) {
    # Reemplaza caracteres raros por "_" y recorta un poco
    $t = $s -replace '[\\\/\:\*\?\"<>\|\#\=\;\,]', '_'
    $t = $t -replace '\s+', ' '
    $t = $t.Trim()
    if ([string]::IsNullOrWhiteSpace($t)) { $t = "NONAME" }
    if ($t.Length -gt 50) { $t = $t.Substring(0, 50).Trim() }
    return $t
}

function Get-RelativePath([string]$fullPath, [string]$base) {
    $baseNorm = (Resolve-Path $base).Path.TrimEnd('\')
    $fullNorm = (Resolve-Path $fullPath).Path
    if ($fullNorm.StartsWith($baseNorm, [System.StringComparison]::OrdinalIgnoreCase)) {
        $rel = $fullNorm.Substring($baseNorm.Length).TrimStart('\')
        return $rel
    }
    return $fullPath
}

function Get-OrCreate-FolderId([string]$folderPath) {
    $metaPath = Join-Path $folderPath ".admeta.json"
    if (Test-Path $metaPath) {
        try {
            $obj = Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json
            if ($obj -and $obj.id) { return [string]$obj.id }
        } catch { }
    }

    $newId = [guid]::NewGuid().ToString()
    $meta = [pscustomobject]@{
        id = $newId
        created_utc = [DateTime]::UtcNow.ToString("o")
    }
    if ($Apply) {
        $meta | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $metaPath -Encoding UTF8
        try { attrib +h +s $metaPath 2>$null } catch { }
    } else {
        Say "Crearía meta file: $metaPath (id=$newId)"
    }
    return $newId
}

function Ensure-OU([string]$name, [string]$parentDn, [string]$desc) {
    $ouDn = "OU=$name,$parentDn"
    $existing = Get-ADOrganizationalUnit -LDAPFilter "(distinguishedName=$ouDn)" -ErrorAction SilentlyContinue
    if (-not $existing) {
        Say "Crear OU: $ouDn"
        if ($Apply) {
            New-ADOrganizationalUnit -Name $name -Path $parentDn -ProtectedFromAccidentalDeletion $false | Out-Null
            Set-ADOrganizationalUnit -Identity $ouDn -Description $desc -ErrorAction SilentlyContinue
        }
    } else {
        # Actualiza descripción si hace falta
        if ($existing.Description -ne $desc) {
            Say "Actualizar descripción OU: $ouDn"
            if ($Apply) {
                Set-ADOrganizationalUnit -Identity $existing.DistinguishedName -Description $desc -ErrorAction SilentlyContinue
            }
        }
    }
    return $ouDn
}

function Find-OU-ById([string]$id) {
    $filter = "(description=*$Tag;id=$id*)"
    return Get-ADOrganizationalUnit -LDAPFilter $filter -SearchBase $BaseOU -SearchScope Subtree -ErrorAction SilentlyContinue
}

function Find-Group-ByIdPerm([string]$id, [string]$perm) {
    $filter = "(description=*$Tag;id=$id;perm=$perm*)"
    return Get-ADGroup -LDAPFilter $filter -SearchBase $BaseOU -SearchScope Subtree -ErrorAction SilentlyContinue
}

function Ensure-OUForFolder([string]$folderId, [string]$segmentName, [string]$parentDn, [string]$relPath) {
    $short = $folderId.Substring(0, 6)
    $ouName = "$(Sanitize-Name $segmentName)_$short"
    $desc = "$Tag;id=$folderId;type=OU;path=$relPath"

    $found = Find-OU-ById $folderId
    if ($found -and $found.Count -gt 1) {
        # si hay más de uno, nos quedamos con el primero (simple)
        $found = $found | Select-Object -First 1
    }

    if (-not $found) {
        return Ensure-OU -name $ouName -parentDn $parentDn -desc $desc
    }

    # Mover si está bajo otro parent
    $desiredDn = "OU=$ouName,$parentDn"
    if ($found.DistinguishedName -ne $desiredDn) {
        # si el parent DN no coincide, intentamos mover y luego renombrar
        if (-not $found.DistinguishedName.EndsWith($parentDn, [System.StringComparison]::OrdinalIgnoreCase)) {
            Say "Mover OU por ID=$folderId a: $parentDn"
            if ($Apply) {
                Move-ADObject -Identity $found.DistinguishedName -TargetPath $parentDn -Confirm:$false
            }
        }

        # Renombrar si el nombre no cuadra
        if ($found.Name -ne $ouName) {
            Say "Renombrar OU (ID=$folderId) a: $ouName"
            if ($Apply) {
                Rename-ADObject -Identity $found.DistinguishedName -NewName $ouName -Confirm:$false
            }
        }
    }

    # Actualiza descripción
    if ($found.Description -ne $desc) {
        Say "Actualizar descripción OU (ID=$folderId)"
        if ($Apply) {
            Set-ADOrganizationalUnit -Identity $desiredDn -Description $desc -ErrorAction SilentlyContinue
        }
    }

    return $desiredDn
}

function Ensure-Group([string]$folderId, [string]$perm, [string]$targetOuDn, [string]$relPath, [string]$relNameForGroup) {
    $short = $folderId.Substring(0, 6)
    $baseName = "$(Sanitize-Name $relNameForGroup)"
    $gName = "$GroupPrefix$baseName" + "_$perm" + "_$short"
    if ($gName.Length -gt 63) { $gName = $gName.Substring(0, 63) }

    $desc = "$Tag;id=$folderId;perm=$perm;path=$relPath"
    $found = Find-Group-ByIdPerm $folderId $perm
    if ($found -and $found.Count -gt 1) {
        $found = $found | Select-Object -First 1
    }

    if (-not $found) {
        Say "Crear grupo: $gName en $targetOuDn"
        if ($Apply) {
            New-ADGroup -Name $gName -GroupScope DomainLocal -GroupCategory Security -Path $targetOuDn -Description $desc | Out-Null
        }
        return $gName
    }

    # Mover si no está en la OU correcta
    if (-not $found.DistinguishedName.EndsWith($targetOuDn, [System.StringComparison]::OrdinalIgnoreCase)) {
        Say "Mover grupo (ID=$folderId perm=$perm) a: $targetOuDn"
        if ($Apply) {
            Move-ADObject -Identity $found.DistinguishedName -TargetPath $targetOuDn -Confirm:$false
        }
    }

    # Renombrar si no coincide
    if ($found.Name -ne $gName) {
        Say "Renombrar grupo (ID=$folderId perm=$perm) a: $gName"
        if ($Apply) {
            Rename-ADObject -Identity $found.DistinguishedName -NewName $gName -Confirm:$false
        }
    }

    # Actualizar descripción
    if ($found.Description -ne $desc) {
        Say "Actualizar descripción grupo (ID=$folderId perm=$perm)"
        if ($Apply) {
            Set-ADGroup -Identity ("CN=$gName,$targetOuDn") -Description $desc -ErrorAction SilentlyContinue
        }
    }

    return $gName
}

function Ensure-StaticOU([string]$name, [string]$parentDn) {
    $ouDn = "OU=$name,$parentDn"
    $existing = Get-ADOrganizationalUnit -LDAPFilter "(distinguishedName=$ouDn)" -ErrorAction SilentlyContinue
    if (-not $existing) {
        Say "Crear OU fija: $ouDn"
        if ($Apply) {
            New-ADOrganizationalUnit -Name $name -Path $parentDn -ProtectedFromAccidentalDeletion $false | Out-Null
        }
    }
    return $ouDn
}

function Ensure-Acl([string]$folderPath, [string[]]$readGroups, [string[]]$writeGroups, [string[]]$execGroups) {
    if (-not (Test-Path $folderPath)) { return }

    Say "ACL check: $folderPath"
    $acl = Get-Acl -LiteralPath $folderPath

    # quitamos reglas viejas SOLO de nuestros grupos, y reponemos
    foreach ($g in @($readGroups + $writeGroups + $execGroups)) {
        if ([string]::IsNullOrWhiteSpace($g)) { continue }
        $acl.Access | Where-Object { $_.IdentityReference -like "*\$g" -or $_.IdentityReference -eq $g } | ForEach-Object {
            $null = $acl.RemoveAccessRule($_)
        }
    }

    # Admin + SYSTEM siempre full (si no existe, no pasa nada)
    $inherit = [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit"
    $prop = [System.Security.AccessControl.PropagationFlags]::None

    $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule($AdminIdentity, "FullControl", $inherit, $prop, "Allow")
    $sysRule   = New-Object System.Security.AccessControl.FileSystemAccessRule("SYSTEM", "FullControl", $inherit, $prop, "Allow")
    $acl.AddAccessRule($adminRule) | Out-Null
    $acl.AddAccessRule($sysRule) | Out-Null

    # Read
    foreach ($g in $readGroups) {
        if ([string]::IsNullOrWhiteSpace($g)) { continue }
        $r = New-Object System.Security.AccessControl.FileSystemAccessRule($g, "ReadAndExecute", $inherit, $prop, "Allow")
        $acl.AddAccessRule($r) | Out-Null
    }

    # Write (Modify)
    foreach ($g in $writeGroups) {
        if ([string]::IsNullOrWhiteSpace($g)) { continue }
        $w = New-Object System.Security.AccessControl.FileSystemAccessRule($g, "Modify", $inherit, $prop, "Allow")
        $acl.AddAccessRule($w) | Out-Null
    }

    # Execute (solo carpeta) - aproximación sencilla
    foreach ($g in $execGroups) {
        if ([string]::IsNullOrWhiteSpace($g)) { continue }
        $rights = [System.Security.AccessControl.FileSystemRights]"Traverse, ExecuteFile, ReadAttributes, ReadPermissions"
        $inh0 = [System.Security.AccessControl.InheritanceFlags]::None
        $p0 = [System.Security.AccessControl.PropagationFlags]::None
        $x = New-Object System.Security.AccessControl.FileSystemAccessRule($g, $rights, $inh0, $p0, "Allow")
        $acl.AddAccessRule($x) | Out-Null
    }

    if ($Apply) {
        Set-Acl -LiteralPath $folderPath -AclObject $acl
    }
}

# -------------------------
# Main
# -------------------------

if (-not (Test-Path $BasePath)) { throw "BasePath no existe: $BasePath" }
$BasePath = (Resolve-Path $BasePath).Path.TrimEnd('\')

Ensure-ModuleAD

# OUs fijas
$LeafReadOU  = Ensure-StaticOU -name $LeafReadOUName  -parentDn $BaseOU
$LeafWriteOU = Ensure-StaticOU -name $LeafWriteOUName -parentDn $BaseOU
$StaleOU     = Ensure-StaticOU -name $StaleOUName     -parentDn $BaseOU

# Inventario de carpetas (hasta MaxDepth)
$folders = New-Object System.Collections.Generic.List[object]

function Scan([string]$path, [int]$depth) {
    if ($depth -gt $MaxDepth) { return }

    $rel = Get-RelativePath $path $BasePath
    $id = Get-OrCreate-FolderId $path

    $folders.Add([pscustomobject]@{
        FullPath = $path
        RelPath  = $rel
        Depth    = $depth
        Id       = $id
    }) | Out-Null

    if ($depth -lt $MaxDepth) {
        Get-ChildItem -LiteralPath $path -Directory -ErrorAction SilentlyContinue | ForEach-Object {
            Scan -path $_.FullName -depth ($depth + 1)
        }
    }
}

# Escanear hijos del base como depth=1 y el base como depth=0
Scan -path $BasePath -depth 0

# Reconciliar: crear/mover/renombrar
$currentIds = @{}
foreach ($f in $folders) { $currentIds[$f.Id] = $true }

# Construye OUs para depth < MaxDepth (nota: el root (depth=0) también puede tener OU si quieres)
# Para simplificar, creamos una OU "ROOT_<short>" bajo BaseOU para el BasePath
$rootId = ($folders | Where-Object { $_.Depth -eq 0 } | Select-Object -First 1).Id
$rootShort = $rootId.Substring(0, 6)
$rootName = "$(Sanitize-Name (Split-Path $BasePath -Leaf))_$rootShort"
$rootDesc = "$Tag;id=$rootId;type=OU;path=."
$RootOU = Ensure-OU -name $rootName -parentDn $BaseOU -desc $rootDesc

# Mapa folderId -> OU DN (para los niveles que sí tienen OU)
$ouById = @{}
$ouById[$rootId] = $RootOU

# Creamos las OUs del árbol (depth 1..MaxDepth-1)
$sorted = $folders | Sort-Object Depth, RelPath
foreach ($f in $sorted) {
    if ($f.Depth -eq 0) { continue }
    if ($f.Depth -ge $MaxDepth) { continue }

    $segments = @()
    if ($f.RelPath -ne "." -and $f.RelPath -ne "") {
        $segments = $f.RelPath.Split('\')
    }

    # parent es la OU del folder padre (según su ID, no por nombre)
    $parentRel = if ($segments.Count -gt 1) { ($segments[0..($segments.Count-2)] -join '\') } else { "." }
    $parentFolder = $folders | Where-Object { $_.RelPath -eq $parentRel } | Select-Object -First 1
    if (-not $parentFolder) { $parentFolder = $folders | Where-Object { $_.Depth -eq 0 } | Select-Object -First 1 }

    $parentOu = $ouById[$parentFolder.Id]
    $segName = $segments[-1]

    $ouDn = Ensure-OUForFolder -folderId $f.Id -segmentName $segName -parentDn $parentOu -relPath $f.RelPath
    $ouById[$f.Id] = $ouDn
}

# Crear grupos y aplicar ACL
foreach ($f in $sorted) {
    if ($f.Depth -gt $MaxDepth) { continue }

    $relNameForGroup = if ($f.RelPath -eq "." -or $f.RelPath -eq "") {
        (Split-Path $BasePath -Leaf)
    } else {
        $f.RelPath -replace '\\', '_'
    }

    if ($f.Depth -lt $MaxDepth) {
        # R y X en OU del folder
        $targetOu = $ouById[$f.Id]
        if (-not $targetOu) { $targetOu = $RootOU }

        $gR = Ensure-Group -folderId $f.Id -perm "R" -targetOuDn $targetOu -relPath $f.RelPath -relNameForGroup $relNameForGroup
        $gX = Ensure-Group -folderId $f.Id -perm "X" -targetOuDn $targetOu -relPath $f.RelPath -relNameForGroup $relNameForGroup

        Ensure-Acl -folderPath $f.FullPath -readGroups @($gR) -writeGroups @() -execGroups @($gX)
    }
    elseif ($f.Depth -eq $MaxDepth) {
        # Nivel final: R en LeafReadOU y W en LeafWriteOU
        $gR = Ensure-Group -folderId $f.Id -perm "R" -targetOuDn $LeafReadOU  -relPath $f.RelPath -relNameForGroup $relNameForGroup
        $gW = Ensure-Group -folderId $f.Id -perm "W" -targetOuDn $LeafWriteOU -relPath $f.RelPath -relNameForGroup $relNameForGroup

        Ensure-Acl -folderPath $f.FullPath -readGroups @($gR) -writeGroups @($gW) -execGroups @()
    }
}

# Objetos "stale": si están gestionados pero ya no existe la carpeta (por ID), se mueven a OU Stale
Say "Buscando objetos gestionados para stale..."
$managedGroups = Get-ADGroup -LDAPFilter "(description=*$Tag;id=*)" -SearchBase $BaseOU -SearchScope Subtree -ErrorAction SilentlyContinue
foreach ($g in $managedGroups) {
    if ($g.Description -match "$Tag;id=([0-9a-fA-F-]{36})") {
        $id = $Matches[1]
        if (-not $currentIds.ContainsKey($id)) {
            if (-not $g.DistinguishedName.EndsWith($StaleOU, [System.StringComparison]::OrdinalIgnoreCase)) {
                Say "Mover grupo a STALE: $($g.Name)"
                if ($Apply) {
                    Move-ADObject -Identity $g.DistinguishedName -TargetPath $StaleOU -Confirm:$false
                }
            }
        }
    }
}

$managedOUs = Get-ADOrganizationalUnit -LDAPFilter "(description=*$Tag;id=*)" -SearchBase $BaseOU -SearchScope Subtree -ErrorAction SilentlyContinue
foreach ($ou in $managedOUs) {
    if ($ou.Description -match "$Tag;id=([0-9a-fA-F-]{36})") {
        $id = $Matches[1]
        if (-not $currentIds.ContainsKey($id)) {
            # No movemos RootOU a stale aunque falte (por seguridad)
            if ($ou.DistinguishedName -eq $RootOU) { continue }

            if (-not $ou.DistinguishedName.EndsWith($StaleOU, [System.StringComparison]::OrdinalIgnoreCase)) {
                Say "Mover OU a STALE: $($ou.Name)"
                if ($Apply) {
                    Move-ADObject -Identity $ou.DistinguishedName -TargetPath $StaleOU -Confirm:$false
                }
            }
        }
    }
}

Say "FIN. (Usa -Apply para aplicar cambios reales.)"
