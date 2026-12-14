using System.Runtime.InteropServices;

// Recherche des DLL natives limitée à deux endroits : le dossier de l'application (wintun.dll) et
// System32 (advapi32, kernel32). Jamais le dossier courant ni le PATH : l'application tourne en
// administrateur, une DLL piégée déposée ailleurs ne doit pas pouvoir être chargée.
[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.AssemblyDirectory | DllImportSearchPath.System32)]
