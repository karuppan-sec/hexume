#include "ArtifactTargets.h"

namespace dfir {

namespace {

QStringList hives(const QStringList &names)
{
    QStringList out;
    for (const QString &n : names)
        for (const char *suffix : {"", ".LOG", ".LOG1", ".LOG2"})
            out << n + QLatin1String(suffix);
    return out;
}

} // namespace

const QVector<ArtifactTarget> &artifactTargets()
{
    using S = ArtifactTarget::Scope;
    static const QVector<ArtifactTarget> targets = {
        // ---- File system ------------------------------------------------------------
        {QStringLiteral("mft"), QStringLiteral("$MFT"), QStringLiteral("File system"),
         QStringLiteral("Master File Table of the volume"), S::NtfsMetadata, {QStringLiteral("$MFT")}},
        {QStringLiteral("usnjrnl"), QStringLiteral("USN journal ($J)"), QStringLiteral("File system"),
         QStringLiteral("File create / delete / rename history"), S::NtfsMetadata, {QStringLiteral("$Extend/$UsnJrnl:$J")}},
        {QStringLiteral("logfile"), QStringLiteral("$LogFile"), QStringLiteral("File system"),
         QStringLiteral("NTFS transaction log"), S::NtfsMetadata, {QStringLiteral("$LogFile")}},
        // ---- Registry ---------------------------------------------------------------
        {QStringLiteral("registry_system"), QStringLiteral("System hives"), QStringLiteral("Registry"),
         QStringLiteral("SYSTEM, SOFTWARE, SAM, SECURITY, DEFAULT + transaction logs"), S::System,
         [] { QStringList p; for (const QString &h : hives({QStringLiteral("SYSTEM"), QStringLiteral("SOFTWARE"), QStringLiteral("SAM"),
                                                             QStringLiteral("SECURITY"), QStringLiteral("DEFAULT")}))
                                     p << QStringLiteral("Windows/System32/config/") + h;
              p << QStringLiteral("Windows/System32/config/RegBack/*"); return p; }()},
        {QStringLiteral("registry_user"), QStringLiteral("User hives"), QStringLiteral("Registry"),
         QStringLiteral("NTUSER.DAT and UsrClass.dat of every profile"), S::User,
         [] { QStringList p = hives({QStringLiteral("NTUSER.DAT")});
              for (const QString &h : hives({QStringLiteral("UsrClass.dat")}))
                  p << QStringLiteral("AppData/Local/Microsoft/Windows/") + h;
              return p; }()},
        {QStringLiteral("amcache"), QStringLiteral("Amcache"), QStringLiteral("Registry"),
         QStringLiteral("Amcache.hve + logs"), S::System,
         [] { QStringList p; for (const QString &h : hives({QStringLiteral("Amcache.hve")}))
                                     p << QStringLiteral("Windows/AppCompat/Programs/") + h;
              return p; }()},
        // ---- Execution --------------------------------------------------------------
        {QStringLiteral("prefetch"), QStringLiteral("Prefetch"), QStringLiteral("Execution"),
         QStringLiteral("Windows/Prefetch/*.pf"), S::System, {QStringLiteral("Windows/Prefetch/*.pf")}},
        {QStringLiteral("recentfilecache"), QStringLiteral("RecentFileCache"), QStringLiteral("Execution"),
         QStringLiteral("Windows 7 era execution evidence"), S::System,
         {QStringLiteral("Windows/AppCompat/Programs/RecentFileCache.bcf")}},
        {QStringLiteral("srum"), QStringLiteral("SRUM"), QStringLiteral("Execution"),
         QStringLiteral("Resource usage database"), S::System, {QStringLiteral("Windows/System32/sru/*")}},
        {QStringLiteral("tasks"), QStringLiteral("Scheduled tasks"), QStringLiteral("Execution"),
         QStringLiteral("Task definitions"), S::System, {QStringLiteral("Windows/System32/Tasks/**"), QStringLiteral("Windows/Tasks/*")}},
        // ---- Event logs -------------------------------------------------------------
        {QStringLiteral("evtx"), QStringLiteral("Event logs"), QStringLiteral("Event logs"),
         QStringLiteral("All .evtx logs"), S::System, {QStringLiteral("Windows/System32/winevt/Logs/*.evtx")}},
        {QStringLiteral("sum"), QStringLiteral("User Access Logging (SUM)"), QStringLiteral("Event logs"),
         QStringLiteral("Windows Server UAL database"), S::System, {QStringLiteral("Windows/System32/LogFiles/Sum/*")}},
        // ---- User activity ----------------------------------------------------------
        {QStringLiteral("lnk"), QStringLiteral("LNK files"), QStringLiteral("User activity"),
         QStringLiteral("Recent items, Office recent, Desktop shortcuts"), S::User,
         {QStringLiteral("AppData/Roaming/Microsoft/Windows/Recent/*.lnk"),
          QStringLiteral("AppData/Roaming/Microsoft/Office/Recent/*.lnk"), QStringLiteral("Desktop/*.lnk")}},
        {QStringLiteral("jumplists"), QStringLiteral("Jump lists"), QStringLiteral("User activity"),
         QStringLiteral("Automatic and custom destinations"), S::User,
         {QStringLiteral("AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/*"),
          QStringLiteral("AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/*")}},
        {QStringLiteral("timeline"), QStringLiteral("Windows Timeline"), QStringLiteral("User activity"),
         QStringLiteral("ActivitiesCache.db"), S::User,
         {QStringLiteral("AppData/Local/ConnectedDevicesPlatform/*/ActivitiesCache.db*")}},
        {QStringLiteral("psreadline"), QStringLiteral("PowerShell history"), QStringLiteral("User activity"),
         QStringLiteral("PSReadLine ConsoleHost_history.txt"), S::User,
         {QStringLiteral("AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*.txt")}},
        {QStringLiteral("recyclebin"), QStringLiteral("Recycle Bin ($I files)"), QStringLiteral("User activity"),
         QStringLiteral("Original names and deletion times"), S::System, {QStringLiteral("$Recycle.Bin/*/$I*")}},
        // ---- Browsers ---------------------------------------------------------------
        {QStringLiteral("browsers"), QStringLiteral("Browser databases"), QStringLiteral("Browsers"),
         QStringLiteral("Chrome, Edge, Firefox history / downloads / cookies"), S::User,
         {QStringLiteral("AppData/Local/Google/Chrome/User Data/*/History"),
          QStringLiteral("AppData/Local/Google/Chrome/User Data/*/Cookies"),
          QStringLiteral("AppData/Local/Google/Chrome/User Data/*/Network/Cookies"),
          QStringLiteral("AppData/Local/Google/Chrome/User Data/*/Web Data"),
          QStringLiteral("AppData/Local/Google/Chrome/User Data/*/Login Data"),
          QStringLiteral("AppData/Local/Microsoft/Edge/User Data/*/History"),
          QStringLiteral("AppData/Local/Microsoft/Edge/User Data/*/Web Data"),
          QStringLiteral("AppData/Roaming/Mozilla/Firefox/Profiles/*/places.sqlite"),
          QStringLiteral("AppData/Roaming/Mozilla/Firefox/Profiles/*/cookies.sqlite"),
          QStringLiteral("AppData/Roaming/Mozilla/Firefox/Profiles/*/formhistory.sqlite")}},
    };
    return targets;
}

const ArtifactTarget *findArtifactTarget(const QString &key)
{
    for (const auto &t : artifactTargets())
        if (t.key == key)
            return &t;
    return nullptr;
}

} // namespace dfir
