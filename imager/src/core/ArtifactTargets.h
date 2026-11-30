// Windows forensic artifacts collected in "Windows artifacts" mode.
// Same set the DFIR Processor parses (modelled on common KAPE triage target sets).
#pragma once

#include <QString>
#include <QStringList>
#include <QVector>

namespace dfir {

struct ArtifactTarget {
    enum Scope { System, User, NtfsMetadata };
    QString key;
    QString title;
    QString category;
    QString description;
    Scope scope = System;
    QStringList patterns;       // relative to the volume root or to each user profile
    bool defaultOn = true;
};

const QVector<ArtifactTarget> &artifactTargets();
const ArtifactTarget *findArtifactTarget(const QString &key);

} // namespace dfir
