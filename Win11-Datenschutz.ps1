#Requires -Version 5.1
<#
.SYNOPSIS
    Win11-Datenschutz - setzt datenschutzfreundliche (DSGVO-orientierte) Einstellungen unter Windows 11.

.DESCRIPTION
    Ohne Parameter startet eine grafische Oberflaeche. Vor jeder Aenderung wird der bisherige Zustand
    aller betroffenen Werte in einer JSON-Sicherung unter %ProgramData%\Win11-Datenschutz gespeichert,
    sodass sich alles wieder rueckgaengig machen laesst.

.EXAMPLE
    .\Win11-Datenschutz.ps1                         # GUI
    .\Win11-Datenschutz.ps1 -List                   # alle Einstellungen mit Id auflisten
    .\Win11-Datenschutz.ps1 -Status                 # aktuellen Zustand anzeigen
    .\Win11-Datenschutz.ps1 -Apply                  # empfohlene Einstellungen setzen
    .\Win11-Datenschutz.ps1 -Apply -Preset All      # alle (auch optionale) setzen
    .\Win11-Datenschutz.ps1 -Apply -Only ad_id,se_web
    .\Win11-Datenschutz.ps1 -Restore latest         # letzte Sicherung zurueckspielen
#>
[CmdletBinding()]
param(
    [switch]$Apply,
    [ValidateSet('Recommended', 'All')][string]$Preset = 'Recommended',
    [string]$Only,
    [switch]$Status,
    [switch]$List,
    [string]$Restore,
    [switch]$NoRestorePoint
)

$ErrorActionPreference = 'Stop'
$AppName  = 'Win11-Datenschutz'
$Version  = '1.0'
$DataDir  = Join-Path $env:ProgramData $AppName
$LogFile  = Join-Path $DataDir 'log.txt'
$script:LogBox = $null

# --------------------------------------------------------------------------------------------
# Administratorrechte (fuer Aendern/Wiederherstellen/GUI)
# --------------------------------------------------------------------------------------------
$isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
$guiMode = -not ($Apply -or $Status -or $List -or $Restore)

if (-not $isAdmin -and ($Apply -or $Restore -or $guiMode)) {
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if (-not $guiMode) { $argList += '-NoExit' }
    $argList += @('-File', "`"$PSCommandPath`"")
    foreach ($k in $PSBoundParameters.Keys) {
        $v = $PSBoundParameters[$k]
        if ($v -is [System.Management.Automation.SwitchParameter]) { if ($v.IsPresent) { $argList += "-$k" } }
        else { $argList += "-$k"; $argList += "`"$v`"" }
    }
    try { Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList ($argList -join ' ') }
    catch { Write-Host 'Abgebrochen: Fuer diese Aktion sind Administratorrechte erforderlich.' -ForegroundColor Red }
    exit
}

try { if (-not (Test-Path -LiteralPath $DataDir)) { New-Item -ItemType Directory -Path $DataDir -Force | Out-Null } } catch {}

# --------------------------------------------------------------------------------------------
# Hilfsfunktionen zur Definition
# --------------------------------------------------------------------------------------------
function RegV {
    param([string]$Path, [string]$Name, $Value, [string]$Kind = 'DWord', [switch]$IfKeyExists)
    [pscustomobject]@{ T = 'Reg'; Path = $Path; Name = $Name; Value = $Value; Kind = $Kind; IfKeyExists = [bool]$IfKeyExists }
}
function Tk {
    param([string]$Full)
    $i = $Full.LastIndexOf('\')
    [pscustomobject]@{ T = 'Task'; TaskPath = $Full.Substring(0, $i + 1); TaskName = $Full.Substring($i + 1) }
}
function StopSvc {
    param([string]$Name)
    [pscustomobject]@{ T = 'Stop'; Name = $Name }
}
function Tweak {
    param([string]$Id, [string]$Cat, [string]$Name, [string]$Desc, [bool]$Rec, [string]$Hint = '', [object[]]$Actions)
    [pscustomobject]@{ Id = $Id; Cat = $Cat; Name = $Name; Desc = $Desc; Rec = $Rec; Hint = $Hint; Actions = @($Actions) }
}

$P   = 'HKLM:\SOFTWARE\Policies\Microsoft'
$PU  = 'HKCU:\Software\Policies\Microsoft'
$CU  = 'HKCU:\Software\Microsoft\Windows\CurrentVersion'
$CDM = "$CU\ContentDeliveryManager"
$ADV = "$CU\Explorer\Advanced"
$CSU = "$CU\CapabilityAccessManager\ConsentStore"
$CSM = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore'
$WS  = "$P\Windows\Windows Search"

$C1 = 'Telemetrie & Diagnose'
$C2 = 'Werbung, Tipps & Vorschlaege'
$C3 = 'Sprache, Freihand & Eingabe'
$C4 = 'Aktivitaeten, Cloud & Synchronisierung'
$C5 = 'Windows-Suche'
$C6 = 'KI-Funktionen & Widgets'
$C7 = 'App-Berechtigungen'
$C8 = 'Microsoft Edge'

# --------------------------------------------------------------------------------------------
# Einstellungen
# --------------------------------------------------------------------------------------------
$Tweaks = @(
    # ---------------- Telemetrie ----------------
    Tweak -Id 'tel_diag' -Cat $C1 -Rec $true -Name 'Diagnosedaten auf Minimum begrenzen' `
        -Hint 'Home/Pro: Minimum ist "Erforderlich"; "Aus" nur Enterprise/Education' `
        -Desc 'Setzt die Richtlinie "Diagnosedaten zulassen" auf die niedrigste Stufe, begrenzt Diagnoseprotokolle und Speicherabbilder und verhindert, dass der Geraetename mitgesendet wird.' `
        -Actions @(
            RegV "$P\Windows\DataCollection" 'AllowTelemetry' 0
            RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection' 'AllowTelemetry' 0
            RegV "$P\Windows\DataCollection" 'LimitDiagnosticLogCollection' 1
            RegV "$P\Windows\DataCollection" 'LimitDumpCollection' 1
            RegV "$P\Windows\DataCollection" 'AllowDeviceNameInTelemetry' 0
        )

    Tweak -Id 'tel_svc' -Cat $C1 -Rec $true -Name 'Telemetrie-Dienste deaktivieren (DiagTrack, dmwappushservice)' `
        -Hint 'dmwappushservice wird nur fuer Intune/MDM benoetigt' `
        -Desc 'Deaktiviert den Dienst "Benutzererfahrung und Telemetrie im verbundenen Modus" (DiagTrack) sowie den WAP-Push-Dienst und stoppt beide.' `
        -Actions @(
            RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\DiagTrack' 'Start' 4 -IfKeyExists
            RegV 'HKLM:\SYSTEM\CurrentControlSet\Services\dmwappushservice' 'Start' 4 -IfKeyExists
            StopSvc 'DiagTrack'
            StopSvc 'dmwappushservice'
        )

    Tweak -Id 'tel_tasks' -Cat $C1 -Rec $true -Name 'Geplante Telemetrie-Aufgaben deaktivieren' `
        -Desc 'Deaktiviert Aufgaben der Aufgabenplanung, die Kompatibilitaets-, Nutzungs- und Diagnosedaten sammeln (Compatibility Appraiser, CEIP, DiskDiagnostic, Feedback).' `
        -Actions @(
            Tk '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser'
            Tk '\Microsoft\Windows\Application Experience\ProgramDataUpdater'
            Tk '\Microsoft\Windows\Autochk\Proxy'
            Tk '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator'
            Tk '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip'
            Tk '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector'
            Tk '\Microsoft\Windows\Feedback\Siuf\DmClient'
            Tk '\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload'
        )

    Tweak -Id 'tel_feedback' -Cat $C1 -Rec $true -Name 'Feedback-Anfragen abschalten' `
        -Desc 'Windows fragt nicht mehr nach Feedback ("Feedbackhaeufigkeit: Nie").' `
        -Actions @(
            RegV 'HKCU:\Software\Microsoft\Siuf\Rules' 'NumberOfSIUFInPeriod' 0
            RegV "$P\Windows\DataCollection" 'DoNotShowFeedbackNotifications' 1
        )

    Tweak -Id 'tel_tailored' -Cat $C1 -Rec $true -Name 'Massgeschneiderte Erfahrungen mit Diagnosedaten aus' `
        -Desc 'Microsoft verwendet Diagnosedaten nicht fuer personalisierte Tipps, Werbung und Empfehlungen.' `
        -Actions @(
            RegV "$CU\Privacy" 'TailoredExperiencesWithDiagnosticDataEnabled' 0
            RegV "$PU\Windows\CloudContent" 'DisableTailoredExperiencesWithDiagnosticData' 1
        )

    Tweak -Id 'tel_wer' -Cat $C1 -Rec $true -Name 'Windows-Fehlerberichterstattung aus' `
        -Hint 'Absturzberichte werden nicht mehr an Microsoft gesendet' `
        -Desc 'Deaktiviert die Windows-Fehlerberichterstattung (WER) und die zugehoerige Upload-Aufgabe.' `
        -Actions @(
            RegV "$P\Windows\Windows Error Reporting" 'Disabled' 1
            RegV 'HKLM:\SOFTWARE\Microsoft\Windows\Windows Error Reporting' 'Disabled' 1
            RegV "$P\PCHealth\ErrorReporting" 'DoReport' 0
            Tk '\Microsoft\Windows\Windows Error Reporting\QueueReporting'
        )

    Tweak -Id 'tel_ceip' -Cat $C1 -Rec $true -Name 'CEIP & Kompatibilitaets-Telemetrie aus' `
        -Desc 'Deaktiviert das Programm zur Verbesserung der Benutzerfreundlichkeit, die Anwendungs-Telemetrie, den Inventory Collector und die Schrittaufzeichnung.' `
        -Actions @(
            RegV "$P\SQMClient\Windows" 'CEIPEnable' 0
            RegV "$P\Windows\AppCompat" 'AITEnable' 0
            RegV "$P\Windows\AppCompat" 'DisableInventory' 1
            RegV "$P\Windows\AppCompat" 'DisableUAR' 1
        )

    Tweak -Id 'tel_hw' -Cat $C1 -Rec $true -Name 'Handschriftdaten nicht teilen' `
        -Desc 'Verhindert die Uebermittlung von Handschrift-Erkennungsdaten und -Fehlerberichten.' `
        -Actions @(
            RegV "$P\Windows\TabletPC" 'PreventHandwritingDataSharing' 1
            RegV "$P\Windows\HandwritingErrorReports" 'PreventHandwritingErrorReports' 1
        )

    # ---------------- Werbung ----------------
    Tweak -Id 'ad_id' -Cat $C2 -Rec $true -Name 'Werbe-ID deaktivieren' `
        -Desc 'Apps koennen die Werbe-ID nicht mehr fuer personalisierte Werbung nutzen.' `
        -Actions @(
            RegV "$CU\AdvertisingInfo" 'Enabled' 0
            RegV "$P\Windows\AdvertisingInfo" 'DisabledByGroupPolicy' 1
        )

    Tweak -Id 'ad_lang' -Cat $C2 -Rec $true -Name 'Websites keinen Zugriff auf die Sprachliste geben' `
        -Desc 'Websites erhalten nicht mehr die Liste Ihrer installierten Sprachen (Fingerprinting).' `
        -Actions @( RegV 'HKCU:\Control Panel\International\User Profile' 'HttpAcceptLanguageOptOut' 1 )

    Tweak -Id 'ad_track' -Cat $C2 -Rec $true -Name 'App-Starts nicht verfolgen' `
        -Hint 'Start zeigt keine "Meistverwendet"-Liste mehr' `
        -Desc 'Windows protokolliert nicht mehr, welche Apps Sie starten.' `
        -Actions @( RegV $ADV 'Start_TrackProgs' 0 )

    Tweak -Id 'ad_settings' -Cat $C2 -Rec $true -Name 'Vorgeschlagene Inhalte in den Einstellungen aus' `
        -Desc 'Keine Vorschlaege und Online-Tipps mehr in der Einstellungen-App.' `
        -Actions @(
            RegV $CDM 'SubscribedContent-338393Enabled' 0
            RegV $CDM 'SubscribedContent-353694Enabled' 0
            RegV $CDM 'SubscribedContent-353696Enabled' 0
            RegV 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' 'AllowOnlineTips' 0
        )

    Tweak -Id 'ad_cdm' -Cat $C2 -Rec $true -Name 'Tipps, App-Vorschlaege & automatische App-Installationen aus' `
        -Desc 'Verhindert, dass Windows ungefragt Werbe-Apps installiert, Tipps anzeigt oder nach Updates die "Einrichtung abschliessen"-Seite zeigt.' `
        -Actions @(
            RegV $CDM 'SilentInstalledAppsEnabled' 0
            RegV $CDM 'SystemPaneSuggestionsEnabled' 0
            RegV $CDM 'SoftLandingEnabled' 0
            RegV $CDM 'PreInstalledAppsEnabled' 0
            RegV $CDM 'PreInstalledAppsEverEnabled' 0
            RegV $CDM 'OemPreInstalledAppsEnabled' 0
            RegV $CDM 'SubscribedContent-338388Enabled' 0
            RegV $CDM 'SubscribedContent-338389Enabled' 0
            RegV $CDM 'SubscribedContent-310093Enabled' 0
            RegV "$CU\UserProfileEngagement" 'ScoobeSystemSettingEnabled' 0
            RegV "$P\Windows\CloudContent" 'DisableWindowsConsumerFeatures' 1
            RegV "$P\Windows\CloudContent" 'DisableConsumerAccountStateContent' 1
            RegV "$P\Windows\CloudContent" 'DisableSoftLanding' 1
        )

    Tweak -Id 'ad_lock' -Cat $C2 -Rec $true -Name 'Sperrbildschirm: Tipps & Werbung aus' `
        -Desc 'Keine "Wissenswertes, Tipps und Tricks" mehr auf dem Sperrbildschirm.' `
        -Actions @(
            RegV $CDM 'RotatingLockScreenOverlayEnabled' 0
            RegV $CDM 'SubscribedContent-338387Enabled' 0
        )

    Tweak -Id 'ad_start' -Cat $C2 -Rec $true -Name 'Start & Explorer: Empfehlungen und Werbehinweise aus' `
        -Desc 'Keine App-Empfehlungen und Konto-Benachrichtigungen im Startmenue, keine OneDrive-/Microsoft-365-Werbung im Explorer.' `
        -Actions @(
            RegV $ADV 'Start_IrisRecommendations' 0
            RegV $ADV 'Start_AccountNotifications' 0
            RegV $ADV 'ShowSyncProviderNotifications' 0
        )

    # ---------------- Eingabe ----------------
    Tweak -Id 'in_speech' -Cat $C3 -Rec $true -Name 'Online-Spracherkennung aus' `
        -Hint 'Sprachausgabe/Diktat nur noch offline' `
        -Desc 'Spracheingaben werden nicht zur Erkennung an Microsoft-Clouddienste gesendet.' `
        -Actions @(
            RegV 'HKCU:\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy' 'HasAccepted' 0
            RegV "$P\InputPersonalization" 'AllowInputPersonalization' 0
        )

    Tweak -Id 'in_ink' -Cat $C3 -Rec $true -Name 'Freihand- und Eingabepersonalisierung aus' `
        -Desc 'Kein persoenliches Woerterbuch aus Tipp- und Freihanddaten, keine Uebermittlung zur Verbesserung der Eingabe, keine Kontakte-Auswertung.' `
        -Actions @(
            RegV 'HKCU:\Software\Microsoft\InputPersonalization' 'RestrictImplicitInkCollection' 1
            RegV 'HKCU:\Software\Microsoft\InputPersonalization' 'RestrictImplicitTextCollection' 1
            RegV 'HKCU:\Software\Microsoft\InputPersonalization\TrainedDataStore' 'HarvestContacts' 0
            RegV 'HKCU:\Software\Microsoft\Personalization\Settings' 'AcceptedPrivacyPolicy' 0
            RegV 'HKCU:\Software\Microsoft\Input\TIPC' 'Enabled' 0
            RegV "$P\InputPersonalization" 'RestrictImplicitInkCollection' 1
            RegV "$P\InputPersonalization" 'RestrictImplicitTextCollection' 1
        )

    # ---------------- Cloud ----------------
    Tweak -Id 'cl_activity' -Cat $C4 -Rec $true -Name 'Aktivitaetsverlauf nicht speichern oder hochladen' `
        -Desc 'Windows speichert keinen Verlauf geoeffneter Dateien/Apps/Websites und sendet ihn nicht an Microsoft.' `
        -Actions @(
            RegV "$P\Windows\System" 'EnableActivityFeed' 0
            RegV "$P\Windows\System" 'PublishUserActivities' 0
            RegV "$P\Windows\System" 'UploadUserActivities' 0
        )

    Tweak -Id 'cl_clipboard' -Cat $C4 -Rec $true -Name 'Zwischenablage nicht geraeteuebergreifend synchronisieren' `
        -Hint 'Lokaler Zwischenablageverlauf (Win+V) bleibt nutzbar' `
        -Desc 'Inhalte der Zwischenablage werden nicht ueber die Microsoft-Cloud mit anderen Geraeten geteilt.' `
        -Actions @( RegV "$P\Windows\System" 'AllowCrossDeviceClipboard' 0 )

    Tweak -Id 'cl_do' -Cat $C4 -Rec $true -Name 'Uebermittlungsoptimierung: kein Update-Austausch mit fremden PCs' `
        -Hint 'Updates kommen nur noch direkt von Microsoft' `
        -Desc 'Ihr PC laedt keine Update-Teile an andere Rechner im Internet hoch und bezieht keine von ihnen.' `
        -Actions @( RegV "$P\Windows\DeliveryOptimization" 'DODownloadMode' 0 )

    Tweak -Id 'cl_sync' -Cat $C4 -Rec $false -Name 'Einstellungs-Synchronisierung mit Microsoft-Konto aus' `
        -Hint 'OPTIONAL: Design, Sprache, Passwoerter werden nicht mehr synchronisiert' `
        -Desc 'Windows-Einstellungen werden nicht mehr im Microsoft-Konto gespeichert und mit anderen Geraeten abgeglichen.' `
        -Actions @(
            RegV "$P\Windows\SettingSync" 'DisableSettingSync' 2
            RegV "$P\Windows\SettingSync" 'DisableSettingSyncUserOverride' 1
        )

    Tweak -Id 'cl_findmydevice' -Cat $C4 -Rec $false -Name '"Mein Geraet suchen" deaktivieren' `
        -Hint 'OPTIONAL: Geraet kann bei Verlust nicht mehr geortet werden' `
        -Desc 'Der Standort des Geraets wird nicht mehr regelmaessig an Microsoft uebermittelt.' `
        -Actions @( RegV "$P\FindMyDevice" 'AllowFindMyDevice' 0 )

    # ---------------- Suche ----------------
    Tweak -Id 'se_web' -Cat $C5 -Rec $true -Name 'Websuche/Bing in der Windows-Suche aus' `
        -Desc 'Suchbegriffe aus dem Startmenue werden nicht mehr an Bing gesendet; nur noch lokale Ergebnisse.' `
        -Actions @(
            RegV "$PU\Windows\Explorer" 'DisableSearchBoxSuggestions' 1
            RegV "$CU\Search" 'BingSearchEnabled' 0
            RegV "$CU\Search" 'CortanaConsent' 0
            RegV $WS 'DisableWebSearch' 1
            RegV $WS 'ConnectedSearchUseWeb' 0
            RegV $WS 'AllowCortana' 0
            RegV $WS 'AllowCloudSearch' 0
            RegV $WS 'AllowSearchToUseLocation' 0
        )

    Tweak -Id 'se_highlights' -Cat $C5 -Rec $true -Name 'Suchhighlights aus' `
        -Desc 'Keine von Microsoft geladenen Tagesinhalte/Werbung im Suchfeld.' `
        -Actions @(
            RegV "$CU\SearchSettings" 'IsDynamicSearchBoxEnabled' 0
            RegV $WS 'EnableDynamicContentInWSB' 0
        )

    Tweak -Id 'se_cloud' -Cat $C5 -Rec $true -Name 'Cloud-Inhaltssuche & Suchverlauf aus' `
        -Desc 'Die Suche durchsucht nicht Microsoft-/Arbeitskonto (OneDrive, Outlook, Bing-Verlauf) und speichert keinen Suchverlauf auf dem Geraet.' `
        -Actions @(
            RegV "$CU\SearchSettings" 'IsMSACloudSearchEnabled' 0
            RegV "$CU\SearchSettings" 'IsAADCloudSearchEnabled' 0
            RegV "$CU\SearchSettings" 'IsDeviceSearchHistoryEnabled' 0
        )

    # ---------------- KI ----------------
    Tweak -Id 'ai_copilot' -Cat $C6 -Rec $true -Name 'Windows Copilot deaktivieren' `
        -Hint 'Neuere Copilot-App ggf. zusaetzlich deinstallieren' `
        -Desc 'Setzt die Richtlinie "Windows Copilot deaktivieren" fuer Benutzer und Computer.' `
        -Actions @(
            RegV "$PU\Windows\WindowsCopilot" 'TurnOffWindowsCopilot' 1
            RegV "$P\Windows\WindowsCopilot" 'TurnOffWindowsCopilot' 1
        )

    Tweak -Id 'ai_recall' -Cat $C6 -Rec $true -Name 'Recall (Momentaufnahmen) & "Click to Do" deaktivieren' `
        -Hint 'Nur auf Copilot+-PCs wirksam' `
        -Desc 'Verhindert, dass Windows regelmaessig Bildschirmfotos speichert und per KI analysiert.' `
        -Actions @(
            RegV "$P\Windows\WindowsAI" 'DisableAIDataAnalysis' 1
            RegV "$P\Windows\WindowsAI" 'AllowRecallEnablement' 0
            RegV "$P\Windows\WindowsAI" 'DisableClickToDo' 1
            RegV "$PU\Windows\WindowsAI" 'DisableAIDataAnalysis' 1
            RegV "$PU\Windows\WindowsAI" 'DisableClickToDo' 1
        )

    Tweak -Id 'ai_widgets' -Cat $C6 -Rec $true -Name 'Widgets & Nachrichten (MSN) deaktivieren' `
        -Desc 'Entfernt das Widgets-Board mit MSN-Nachrichten und Werbung.' `
        -Actions @( RegV "$P\Dsh" 'AllowNewsAndInterests' 0 )

    # ---------------- Berechtigungen ----------------
    Tweak -Id 'pm_personal' -Cat $C7 -Rec $true -Name 'App-Zugriff auf persoenliche Daten sperren' `
        -Hint 'Kontakte, Kalender, E-Mail, Anrufe, Nachrichten, Aufgaben, Kontoinfo, App-Diagnose' `
        -Desc 'Store-Apps duerfen nicht mehr auf Kontoinformationen, Kontakte, Kalender, Anrufe/Anrufliste, E-Mail, Aufgaben, Nachrichten und Diagnoseinfos anderer Apps zugreifen. Kann unter Einstellungen > Datenschutz und Sicherheit wieder aktiviert werden.' `
        -Actions @(
            foreach ($c in 'userAccountInformation', 'contacts', 'appointments', 'phoneCall', 'phoneCallHistory', 'email', 'userDataTasks', 'chat', 'appDiagnostics') {
                RegV "$CSU\$c" 'Value' 'Deny' 'String'
            }
        )

    Tweak -Id 'pm_location' -Cat $C7 -Rec $false -Name 'Standortdienste deaktivieren' `
        -Hint 'OPTIONAL: Wetter, Karten, autom. Zeitzone gehen nicht mehr' `
        -Desc 'Schaltet die Ortung fuer das gesamte Geraet aus.' `
        -Actions @( RegV "$CSM\location" 'Value' 'Deny' 'String' )

    Tweak -Id 'pm_cammic' -Cat $C7 -Rec $false -Name 'App-Zugriff auf Kamera & Mikrofon sperren' `
        -Hint 'OPTIONAL: Teams/Zoom/Videocalls funktionieren nicht mehr' `
        -Desc 'Apps duerfen nicht mehr auf Kamera und Mikrofon zugreifen.' `
        -Actions @(
            RegV "$CSU\webcam" 'Value' 'Deny' 'String'
            RegV "$CSU\microphone" 'Value' 'Deny' 'String'
        )

    Tweak -Id 'pm_files' -Cat $C7 -Rec $false -Name 'App-Zugriff auf Dokumente, Bilder, Videos & Dateisystem sperren' `
        -Hint 'OPTIONAL: betrifft nur Store-Apps' `
        -Desc 'Store-Apps duerfen nicht mehr direkt auf Bibliotheken und das Dateisystem zugreifen.' `
        -Actions @(
            foreach ($c in 'documentsLibrary', 'picturesLibrary', 'videosLibrary', 'broadFileSystemAccess') {
                RegV "$CSU\$c" 'Value' 'Deny' 'String'
            }
        )

    # ---------------- Edge ----------------
    Tweak -Id 'edge' -Cat $C8 -Rec $true -Name 'Edge: Telemetrie, Personalisierung & Werbung aus' `
        -Hint 'Edge zeigt danach "Von Ihrer Organisation verwaltet"' `
        -Desc 'Setzt Edge-Richtlinien: keine optionalen Diagnosedaten, keine Personalisierung anhand des Browserverlaufs, Do-Not-Track, kein Shopping-Assistent, keine Empfehlungen/Rewards/Newsfeed, keine Seitenleiste (Copilot), keine Web-Fehlerseiten.' `
        -Actions @(
            RegV "$P\Edge" 'DiagnosticData' 0
            RegV "$P\Edge" 'PersonalizationReportingEnabled' 0
            RegV "$P\Edge" 'UserFeedbackAllowed' 0
            RegV "$P\Edge" 'ConfigureDoNotTrack' 1
            RegV "$P\Edge" 'AlternateErrorPagesEnabled' 0
            RegV "$P\Edge" 'ResolveNavigationErrorsUseWebService' 0
            RegV "$P\Edge" 'EdgeShoppingAssistantEnabled' 0
            RegV "$P\Edge" 'ShowRecommendationsEnabled' 0
            RegV "$P\Edge" 'SpotlightExperiencesAndRecommendationsEnabled' 0
            RegV "$P\Edge" 'ShowMicrosoftRewards' 0
            RegV "$P\Edge" 'NewTabPageContentEnabled' 0
            RegV "$P\Edge" 'HubsSidebarEnabled' 0
        )
)

# --------------------------------------------------------------------------------------------
# Logging
# --------------------------------------------------------------------------------------------
function Write-Log {
    param([string]$Msg, [ValidateSet('INFO', 'OK', 'WARN', 'ERR')][string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Msg
    try { Add-Content -LiteralPath $LogFile -Value ("{0:yyyy-MM-dd} {1}" -f (Get-Date), $line) -Encoding UTF8 } catch {}
    if ($script:LogBox) {
        $script:LogBox.AppendText($line + [Environment]::NewLine)
        [System.Windows.Forms.Application]::DoEvents()
    } else {
        $color = @{ INFO = 'Gray'; OK = 'Green'; WARN = 'Yellow'; ERR = 'Red' }[$Level]
        Write-Host $line -ForegroundColor $color
    }
}

# --------------------------------------------------------------------------------------------
# Zustand pruefen
# --------------------------------------------------------------------------------------------
function Get-RegKey([string]$Path) { Get-Item -LiteralPath $Path -ErrorAction SilentlyContinue }

function Get-TaskObj($a) {
    Get-ScheduledTask -TaskPath $a.TaskPath -TaskName $a.TaskName -ErrorAction SilentlyContinue
}

# liefert 'ok', 'open' oder 'na' (nicht anwendbar)
function Get-ActionState($a) {
    if ($a.T -eq 'Reg') {
        $k = Get-RegKey $a.Path
        if (-not $k) { if ($a.IfKeyExists) { return 'na' } else { return 'open' } }
        if ($k.GetValueNames() -notcontains $a.Name) { return 'open' }
        if ("$($k.GetValue($a.Name))" -eq "$($a.Value)") { return 'ok' } else { return 'open' }
    }
    if ($a.T -eq 'Task') {
        $t = Get-TaskObj $a
        if (-not $t) { return 'na' }
        if ($t.State -eq 'Disabled') { return 'ok' } else { return 'open' }
    }
    return 'na'
}

function Get-TweakState($tw) {
    $s = @($tw.Actions | ForEach-Object { Get-ActionState $_ } | Where-Object { $_ -ne 'na' })
    if ($s.Count -eq 0) { return 'n/a' }
    $ok = @($s | Where-Object { $_ -eq 'ok' }).Count
    if ($ok -eq $s.Count) { return 'Gesetzt' }
    if ($ok -eq 0) { return 'Offen' }
    return "Teilweise ($ok/$($s.Count))"
}

# --------------------------------------------------------------------------------------------
# Sicherung / Anwenden / Wiederherstellen
# --------------------------------------------------------------------------------------------
$script:Backup = New-Object System.Collections.ArrayList
$script:BackupSeen = @{}

function Save-State($a) {
    if ($a.T -eq 'Reg') {
        $id = "REG|$($a.Path)|$($a.Name)"
        if ($script:BackupSeen.ContainsKey($id)) { return }
        $e = [ordered]@{ T = 'Reg'; Path = $a.Path; Name = $a.Name; Existed = $false; Value = $null; Kind = $null }
        $k = Get-RegKey $a.Path
        if ($k -and ($k.GetValueNames() -contains $a.Name)) {
            $e.Existed = $true
            $e.Value = $k.GetValue($a.Name, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            $e.Kind = $k.GetValueKind($a.Name).ToString()
        }
    } elseif ($a.T -eq 'Task') {
        $id = "TASK|$($a.TaskPath)$($a.TaskName)"
        if ($script:BackupSeen.ContainsKey($id)) { return }
        $t = Get-TaskObj $a
        if (-not $t) { return }
        $e = [ordered]@{ T = 'Task'; TaskPath = $a.TaskPath; TaskName = $a.TaskName; Enabled = ($t.State -ne 'Disabled') }
    } else { return }
    [void]$script:Backup.Add([pscustomobject]$e)
    $script:BackupSeen[$id] = $true
}

function Invoke-Action($a) {
    switch ($a.T) {
        'Reg' {
            if ($a.IfKeyExists -and -not (Test-Path -LiteralPath $a.Path)) { return }
            Save-State $a
            if (-not (Test-Path -LiteralPath $a.Path)) { New-Item -Path $a.Path -Force | Out-Null }
            New-ItemProperty -LiteralPath $a.Path -Name $a.Name -Value $a.Value -PropertyType $a.Kind -Force | Out-Null
        }
        'Task' {
            $t = Get-TaskObj $a
            if (-not $t) { return }
            Save-State $a
            if ($t.State -ne 'Disabled') { Disable-ScheduledTask -InputObject $t | Out-Null }
        }
        'Stop' {
            $svc = Get-Service -Name $a.Name -ErrorAction SilentlyContinue
            if ($svc -and $svc.Status -ne 'Stopped') { Stop-Service -InputObject $svc -Force }
        }
    }
}

function New-RestorePoint {
    Write-Log 'Erstelle Systemwiederherstellungspunkt (kann bis zu einer Minute dauern) ...'
    try {
        $w = $null
        Checkpoint-Computer -Description "$AppName vor Aenderungen" -RestorePointType MODIFY_SETTINGS `
            -WarningVariable w -WarningAction SilentlyContinue
        if ($w) { Write-Log "Wiederherstellungspunkt: $($w -join ' ')" 'WARN' }
        else { Write-Log 'Wiederherstellungspunkt erstellt.' 'OK' }
    } catch {
        Write-Log "Kein Wiederherstellungspunkt moeglich (Computerschutz aus?): $($_.Exception.Message)" 'WARN'
        Write-Log 'Die eigene JSON-Sicherung wird trotzdem angelegt.' 'INFO'
    }
}

function Invoke-Apply([object[]]$Selected, [bool]$RestorePoint) {
    $script:Backup.Clear(); $script:BackupSeen.Clear()
    Write-Log "=== $AppName $Version - wende $($Selected.Count) Einstellung(en) an ==="
    if ($RestorePoint) { New-RestorePoint }
    $errors = 0
    foreach ($tw in $Selected) {
        $failed = $false
        foreach ($a in $tw.Actions) {
            try { Invoke-Action $a }
            catch {
                $failed = $true; $errors++
                $what = if ($a.T -eq 'Reg') { "$($a.Path)\$($a.Name)" } elseif ($a.T -eq 'Task') { "$($a.TaskPath)$($a.TaskName)" } else { $a.Name }
                Write-Log "$($tw.Name): $what -> $($_.Exception.Message)" 'WARN'
            }
        }
        if (-not $failed) { Write-Log $tw.Name 'OK' }
    }
    if ($script:Backup.Count -gt 0) {
        $file = Join-Path $DataDir ('Backup_{0:yyyyMMdd_HHmmss}.json' -f (Get-Date))
        ConvertTo-Json -InputObject @($script:Backup) -Depth 5 | Set-Content -LiteralPath $file -Encoding UTF8
        Write-Log "Sicherung gespeichert: $file" 'OK'
    }
    if ($errors) { Write-Log "Fertig mit $errors Warnung(en)." 'WARN' } else { Write-Log 'Fertig ohne Fehler.' 'OK' }
    Write-Log 'Bitte Windows neu starten, damit alle Aenderungen wirksam werden.'
    return $errors
}

# Lesbare Beschreibung, was ein Eintrag beim Anwenden konkret tut
function Format-TweakDetails($tw) {
    $nl = "`r`n"
    $lines = New-Object System.Collections.Generic.List[string]
    $lines.Add("$($tw.Name)   [Id: $($tw.Id)]")
    $lines.Add('')
    $lines.Add("WAS PASSIERT:  $($tw.Desc)")
    if ($tw.Hint) { $lines.Add("HINWEIS:  $($tw.Hint)") }
    $lines.Add('')
    $lines.Add('TECHNISCHE AENDERUNGEN (aktueller Zustand in Klammern):')
    foreach ($a in $tw.Actions) {
        $st = switch (Get-ActionState $a) { 'ok' { 'bereits gesetzt' } 'open' { 'noch offen' } default { 'nicht vorhanden' } }
        switch ($a.T) {
            'Reg'  { $p = $a.Path -replace '^HKLM:', 'HKLM' -replace '^HKCU:', 'HKCU'
                     $lines.Add("  - Registry  $p\$($a.Name) = $($a.Value)   ($st)") }
            'Task' { $lines.Add("  - Aufgabe deaktivieren  $($a.TaskPath)$($a.TaskName)   ($st)") }
            'Stop' { $lines.Add("  - Dienst sofort stoppen  $($a.Name)") }
        }
    }
    $lines -join $nl
}

function Get-LatestBackup {
    Get-ChildItem -LiteralPath $DataDir -Filter 'Backup_*.json' -ErrorAction SilentlyContinue |
        Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
}

function Invoke-Restore([string]$File) {
    Write-Log "=== Stelle Sicherung wieder her: $File ==="
    $raw = ConvertFrom-Json (Get-Content -LiteralPath $File -Raw -Encoding UTF8)
    $items = @($raw | ForEach-Object { $_ })
    [array]::Reverse($items)
    $errors = 0
    foreach ($e in $items) {
        try {
            if ($e.T -eq 'Reg') {
                if ($e.Existed) {
                    if (-not (Test-Path -LiteralPath $e.Path)) { New-Item -Path $e.Path -Force | Out-Null }
                    $v = $e.Value
                    if ($e.Kind -eq 'Binary') { $v = [byte[]]@($v) }
                    elseif ($e.Kind -eq 'MultiString') { $v = [string[]]@($v) }
                    New-ItemProperty -LiteralPath $e.Path -Name $e.Name -Value $v -PropertyType $e.Kind -Force | Out-Null
                } elseif (Test-Path -LiteralPath $e.Path) {
                    Remove-ItemProperty -LiteralPath $e.Path -Name $e.Name -ErrorAction SilentlyContinue
                }
            } elseif ($e.T -eq 'Task' -and $e.Enabled) {
                Enable-ScheduledTask -TaskPath $e.TaskPath -TaskName $e.TaskName | Out-Null
            }
        } catch {
            $errors++
            Write-Log "$($e.Path)$($e.TaskPath)\$($e.Name)$($e.TaskName): $($_.Exception.Message)" 'WARN'
        }
    }
    Write-Log "Wiederherstellung abgeschlossen ($($items.Count) Eintraege, $errors Warnung(en)). Bitte neu starten." 'OK'
    return $errors
}

# Prueft, ob das Skript unter einem anderen Konto laeuft als der angemeldete Desktop-Benutzer
# (dann landen die HKCU-Einstellungen im falschen Profil).
function Get-UserMismatch {
    try {
        $p = Get-CimInstance Win32_Process -Filter "Name='explorer.exe'" | Select-Object -First 1
        if (-not $p) { return $null }
        $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner
        $desk = "$($o.Domain)\$($o.User)"
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().Name
        if ($desk -ne $me) { return $desk }
    } catch {}
    return $null
}

# --------------------------------------------------------------------------------------------
# GUI
# --------------------------------------------------------------------------------------------
function Show-Gui {
    try {
        Add-Type -Namespace W11DS -Name Native -MemberDefinition @'
[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();
[DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
[DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
'@
        [void][W11DS.Native]::SetProcessDPIAware()
    } catch {}

    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()

    $g = [System.Drawing.Graphics]::FromHwnd([IntPtr]::Zero); $s = $g.DpiX / 96; $g.Dispose()
    function Px([double]$v) { [int]($v * $s) }

    $form = New-Object System.Windows.Forms.Form
    $form.Text = "Windows 11 Datenschutz (DSGVO)  v$Version"
    $form.Size = New-Object System.Drawing.Size((Px 1100), (Px 800))
    $form.MinimumSize = New-Object System.Drawing.Size((Px 800), (Px 560))
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    # Liste
    $lv = New-Object System.Windows.Forms.ListView
    $lv.Dock = 'Fill'; $lv.View = 'Details'; $lv.CheckBoxes = $true; $lv.FullRowSelect = $true
    $lv.ShowGroups = $true; $lv.HideSelection = $false; $lv.MultiSelect = $false; $lv.ShowItemToolTips = $true
    [void]$lv.Columns.Add('Einstellung', (Px 470))
    [void]$lv.Columns.Add('Status', (Px 120))
    [void]$lv.Columns.Add('Hinweis', (Px 460))

    $groups = @{}
    foreach ($tw in $Tweaks) {
        if (-not $groups.ContainsKey($tw.Cat)) {
            $grp = New-Object System.Windows.Forms.ListViewGroup($tw.Cat, $tw.Cat)
            [void]$lv.Groups.Add($grp); $groups[$tw.Cat] = $grp
        }
        $it = New-Object System.Windows.Forms.ListViewItem($tw.Name)
        [void]$it.SubItems.Add('...')
        [void]$it.SubItems.Add($tw.Hint)
        $it.UseItemStyleForSubItems = $false
        $it.ToolTipText = $tw.Desc
        $it.Group = $groups[$tw.Cat]; $it.Tag = $tw; $it.Checked = $tw.Rec
        [void]$lv.Items.Add($it)
    }

    # Kopfzeile
    $head = New-Object System.Windows.Forms.Label
    $head.Dock = 'Top'; $head.Height = (Px 58); $head.Padding = New-Object System.Windows.Forms.Padding((Px 8))
    $head.Text = "Haken = wird gesetzt. Empfohlene Einstellungen sind vorausgewaehlt, Eintraege mit OPTIONAL koennen Funktionen einschraenken.`r`nVor jeder Aenderung wird automatisch eine Sicherung erstellt - mit ""Sicherung wiederherstellen"" laesst sich alles rueckgaengig machen."

    # Unterer Bereich
    $bottom = New-Object System.Windows.Forms.Panel
    $bottom.Dock = 'Bottom'; $bottom.Height = (Px 340)

    $desc = New-Object System.Windows.Forms.TextBox
    $desc.Dock = 'Top'; $desc.Height = (Px 150); $desc.Multiline = $true; $desc.ReadOnly = $true
    $desc.ScrollBars = 'Vertical'; $desc.BackColor = [System.Drawing.Color]::FromArgb(245, 248, 255)
    $desc.Text = 'Eintrag anklicken, um zu sehen, was genau passiert, wenn der Haken gesetzt ist.'

    $log = New-Object System.Windows.Forms.TextBox
    $log.Dock = 'Fill'; $log.Multiline = $true; $log.ReadOnly = $true; $log.ScrollBars = 'Vertical'
    $log.Font = New-Object System.Drawing.Font('Consolas', 9)
    $log.BackColor = [System.Drawing.Color]::White
    $script:LogBox = $log

    $btns = New-Object System.Windows.Forms.FlowLayoutPanel
    $btns.Dock = 'Bottom'; $btns.Height = (Px 46); $btns.Padding = New-Object System.Windows.Forms.Padding((Px 4))
    $btns.WrapContents = $false

    function New-Btn([string]$Text, [double]$W) {
        $b = New-Object System.Windows.Forms.Button
        $b.Text = $Text; $b.Width = (Px $W); $b.Height = (Px 32)
        [void]$btns.Controls.Add($b); $b
    }
    $bRec     = New-Btn 'Empfohlene' 100
    $bAll     = New-Btn 'Alle' 60
    $bNone    = New-Btn 'Keine' 60
    $bRefresh = New-Btn 'Status pruefen' 115
    $bApply   = New-Btn 'Ausgewaehlte anwenden' 175
    $bApply.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $bRestore = New-Btn 'Sicherung wiederherstellen...' 200
    $bFolder  = New-Btn 'Ordner' 70
    $chkRp = New-Object System.Windows.Forms.CheckBox
    $chkRp.Text = 'Wiederherstellungspunkt'; $chkRp.Checked = $true; $chkRp.AutoSize = $true
    $chkRp.Margin = New-Object System.Windows.Forms.Padding((Px 10), (Px 9), 0, 0)
    [void]$btns.Controls.Add($chkRp)

    $bottom.Controls.Add($log)
    $bottom.Controls.Add($desc)
    $bottom.Controls.Add($btns)

    $form.Controls.Add($lv)
    $form.Controls.Add($bottom)
    $form.Controls.Add($head)

    $refresh = {
        $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
        foreach ($it in $lv.Items) {
            $st = Get-TweakState $it.Tag
            $it.SubItems[1].Text = $st
            $col = [System.Drawing.Color]::Gray
            if ($st -eq 'Gesetzt') { $col = [System.Drawing.Color]::ForestGreen }
            elseif ($st -like 'Teilweise*') { $col = [System.Drawing.Color]::DarkOrange }
            elseif ($st -eq 'Offen') { $col = [System.Drawing.Color]::Firebrick }
            $it.SubItems[1].ForeColor = $col
        }
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
    $setButtons = { param($en) foreach ($c in $btns.Controls) { $c.Enabled = $en } }

    $lv.Add_SelectedIndexChanged({
        if ($lv.SelectedItems.Count -gt 0) {
            $desc.Text = Format-TweakDetails $lv.SelectedItems[0].Tag
        }
    })
    # Beim Haken setzen/entfernen ebenfalls Details zeigen und Zaehler aktualisieren
    $lv.Add_ItemChecked({
        param($sender, $e)
        if ($form.Visible) {
            $e.Item.Selected = $true
            $form.Text = "Windows 11 Datenschutz (DSGVO)  v$Version   -   $($lv.CheckedItems.Count) von $($lv.Items.Count) ausgewaehlt"
        }
    })
    $bRec.Add_Click({ foreach ($it in $lv.Items) { $it.Checked = $it.Tag.Rec } })
    $bAll.Add_Click({ foreach ($it in $lv.Items) { $it.Checked = $true } })
    $bNone.Add_Click({ foreach ($it in $lv.Items) { $it.Checked = $false } })
    $bRefresh.Add_Click({ & $refresh; Write-Log 'Status aktualisiert.' })
    $bFolder.Add_Click({ Start-Process explorer.exe $DataDir })

    $bApply.Add_Click({
        $sel = @($lv.CheckedItems | ForEach-Object { $_.Tag })
        if ($sel.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show('Keine Einstellung ausgewaehlt.', $AppName); return }
        $r = [System.Windows.Forms.MessageBox]::Show(
            "$($sel.Count) Einstellung(en) jetzt anwenden?`n`nDer bisherige Zustand wird vorher gesichert.",
            $AppName, 'YesNo', 'Question')
        if ($r -ne 'Yes') { return }
        & $setButtons $false
        try { $err = Invoke-Apply $sel $chkRp.Checked } finally { & $refresh; & $setButtons $true }
        $msg = if ($err) { "Fertig mit $err Warnung(en) - Details im Protokoll." } else { 'Fertig.' }
        [void][System.Windows.Forms.MessageBox]::Show("$msg`n`nBitte Windows neu starten.", $AppName, 'OK', 'Information')
    })

    $bRestore.Add_Click({
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.InitialDirectory = $DataDir
        $dlg.Filter = 'Sicherung (Backup_*.json)|Backup_*.json|Alle Dateien|*.*'
        if ($dlg.ShowDialog($form) -ne 'OK') { return }
        $r = [System.Windows.Forms.MessageBox]::Show(
            "Zustand aus`n$($dlg.FileName)`nwiederherstellen?", $AppName, 'YesNo', 'Question')
        if ($r -ne 'Yes') { return }
        & $setButtons $false
        try { [void](Invoke-Restore $dlg.FileName) } finally { & $refresh; & $setButtons $true }
        [void][System.Windows.Forms.MessageBox]::Show('Wiederherstellung abgeschlossen. Bitte Windows neu starten.', $AppName)
    })

    $form.Add_Shown({
        # Konsolenfenster erst ausblenden, wenn die GUI sicher steht
        try { [void][W11DS.Native]::ShowWindow([W11DS.Native]::GetConsoleWindow(), 0) } catch {}
        Write-Log "$AppName $Version  |  Windows-Build $([Environment]::OSVersion.Version.Build)  |  Daten: $DataDir"
        if ([Environment]::OSVersion.Version.Build -lt 22000) { Write-Log 'Dies ist kein Windows 11 - einige Einstellungen wirken evtl. nicht.' 'WARN' }
        $other = Get-UserMismatch
        if ($other) {
            Write-Log "Achtung: Das Programm laeuft als '$([Security.Principal.WindowsIdentity]::GetCurrent().Name)', angemeldet ist '$other'. Benutzereinstellungen (HKCU) gelten nur fuer das ausfuehrende Konto!" 'WARN'
        }
        & $refresh
        Write-Log 'Status geprueft. Bereit.'
    })

    [void]$form.ShowDialog()
}

# --------------------------------------------------------------------------------------------
# Einstiegspunkt
# --------------------------------------------------------------------------------------------
if ($List) {
    $Tweaks | Select-Object Id, @{ n = 'Empfohlen'; e = { if ($_.Rec) { 'ja' } else { '-' } } },
        @{ n = 'Kategorie'; e = { $_.Cat } }, Name | Format-Table -AutoSize
    return
}

if ($Status) {
    $Tweaks | ForEach-Object {
        [pscustomobject]@{ Id = $_.Id; Status = (Get-TweakState $_); Name = $_.Name }
    } | Format-Table -AutoSize
    return
}

if ($Restore) {
    $file = if ($Restore -eq 'latest') { Get-LatestBackup } else { $Restore }
    if (-not $file -or -not (Test-Path -LiteralPath $file)) { Write-Log "Sicherung nicht gefunden: $Restore" 'ERR'; exit 1 }
    $err = Invoke-Restore $file
    exit ([int]($err -gt 0))
}

if ($Apply) {
    if ($Only) {
        $ids = $Only -split '[,; ]+' | Where-Object { $_ }
        $unknown = $ids | Where-Object { $_ -notin $Tweaks.Id }
        if ($unknown) { Write-Log "Unbekannte Id(s): $($unknown -join ', ')  (Liste mit -List)" 'ERR'; exit 1 }
        $sel = @($Tweaks | Where-Object { $_.Id -in $ids })
    } elseif ($Preset -eq 'All') {
        $sel = @($Tweaks)
    } else {
        $sel = @($Tweaks | Where-Object { $_.Rec })
    }
    $other = Get-UserMismatch
    if ($other) { Write-Log "Achtung: Benutzereinstellungen (HKCU) gelten fuer das ausfuehrende Konto, nicht fuer '$other'." 'WARN' }
    $err = Invoke-Apply $sel (-not $NoRestorePoint)
    exit ([int]($err -gt 0))
}

try {
    Show-Gui
} catch {
    $msg = "Fehler beim Starten der Oberflaeche:`r`n`r`n$($_.Exception.Message)`r`n`r`n$($_.InvocationInfo.PositionMessage)"
    try { Add-Content -LiteralPath $LogFile -Value $msg -Encoding UTF8 } catch {}
    try { [void][W11DS.Native]::ShowWindow([W11DS.Native]::GetConsoleWindow(), 5) } catch {}
    Write-Host $msg -ForegroundColor Red
    try { [void][System.Windows.Forms.MessageBox]::Show($msg, $AppName, 'OK', 'Error') } catch {}
    exit 1
}
