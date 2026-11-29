// Wizard pages of the Imager.
#pragma once

#include "core/Types.h"

#include <QFutureWatcher>
#include <QTimer>
#include <QWidget>

#include <memory>
#include <optional>

class QCheckBox;
class QComboBox;
class QGroupBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QTableWidget;
class QTextBrowser;
class QTreeWidget;

namespace dfir {

class EngineBase;
class SectorMap;
class SectorMapWidget;

// State shared by all pages.
struct WizardContext {
    AcquisitionSettings settings;
    QVector<DeviceInfo> disks;                  // last enumeration
    std::optional<DeviceInfo> destinationDisk;  // disk holding the destination folder
    AcquisitionResult result;
    std::shared_ptr<SectorMap> map;             // sector map of the last disk acquisition
    // Collection modes: size of the current selection (from a background scan)
    int collectionFiles = 0;
    quint64 collectionBytes = 0;
    QStringList collectionRoots;                // volumes / folders the selection reads from
};

class WizardPage : public QWidget {
    Q_OBJECT
public:
    explicit WizardPage(WizardContext *ctx, QWidget *parent = nullptr) : QWidget(parent), m_ctx(ctx) {}
    virtual QString title() const = 0;
    virtual QString subtitle() const = 0;
    virtual void enterPage() {}
    // Validate the page and copy its values into the context.
    virtual bool commitPage() { return true; }

protected:
    WizardContext *m_ctx;
};

// ---------------------------------------------------------------------------
class StartPage : public WizardPage {
    Q_OBJECT
public:
    explicit StartPage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Start"); }
    QString subtitle() const override { return {}; }

signals:
    void modeChosen(dfir::AcquisitionMode mode);
};

// ---------------------------------------------------------------------------
class SourcePage : public WizardPage {
    Q_OBJECT
public:
    explicit SourcePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Select disk"); }
    QString subtitle() const override { return tr("Choose the evidence disk to acquire. It is opened strictly read-only."); }
    void enterPage() override;
    bool commitPage() override;

public slots:
    void refresh();

private slots:
    void addImageFile();
    void updateDetails();

private:
    void populate();
    QTableWidget *m_table;
    QLabel *m_details;
    QLabel *m_privBanner;
    QVector<DeviceInfo> m_rows;
    QVector<DeviceInfo> m_files;
};

// Shared by the two collection source pages: background size scan + raw option.
class CollectionSourceBase : public WizardPage {
    Q_OBJECT
public:
    explicit CollectionSourceBase(WizardContext *ctx, QWidget *parent = nullptr);

protected:
    void scheduleScan();                       // debounced
    virtual AcquisitionSettings draftSettings() const = 0;
    QLabel *m_banner;
    QLabel *m_summary;
    QCheckBox *m_raw;
    void updateBanner();

private:
    void runScan();
    QTimer m_scanTimer;
    QFutureWatcher<QPair<int, quint64>> m_scan;
};

class LogicalSourcePage : public CollectionSourceBase {
    Q_OBJECT
public:
    explicit LogicalSourcePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Select files"); }
    QString subtitle() const override { return tr("Choose the files and folders to collect. Folders are collected with everything inside them."); }
    void enterPage() override;
    bool commitPage() override;

protected:
    AcquisitionSettings draftSettings() const override;

private:
    void addPaths(const QStringList &paths);
    QTreeWidget *m_list;
};

class ArtifactSourcePage : public CollectionSourceBase {
    Q_OBJECT
public:
    explicit ArtifactSourcePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Select artifacts"); }
    QString subtitle() const override { return tr("Choose the Windows volume and which forensic artifacts to collect."); }
    void enterPage() override;
    bool commitPage() override;

protected:
    AcquisitionSettings draftSettings() const override;

private:
    void fillVolumes();
    QString currentRoot() const;
    QComboBox *m_volume;
    QTreeWidget *m_targets;
};

// ---------------------------------------------------------------------------
class DestinationPage : public WizardPage {
    Q_OBJECT
public:
    explicit DestinationPage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Destination"); }
    QString subtitle() const override;
    void enterPage() override;
    bool commitPage() override;

private slots:
    void browse();
    void updateInfo();
    void formatChanged();

private:
    ImageFormat currentFormat() const;
    bool collection() const { return isCollectionMode(m_ctx->settings.mode); }
    quint64 neededBytes() const;
    QString sourceConflict(const QString &dir) const;
    QLineEdit *m_dir;
    QLineEdit *m_base;
    QGroupBox *m_formatBox;
    QLabel *m_containerNote;
    QComboBox *m_format;
    QComboBox *m_compression;
    QSpinBox *m_segment;
    QCheckBox *m_sha256;
    QCheckBox *m_verify;
    QWidget *m_retriesRow;
    QSpinBox *m_retries;
    QCheckBox *m_kernelRo;
    QLabel *m_info;
    AcquisitionMode m_lastMode = AcquisitionMode::PhysicalDisk;
};

// ---------------------------------------------------------------------------
class CasePage : public WizardPage {
    Q_OBJECT
public:
    explicit CasePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Case details"); }
    QString subtitle() const override
    {
        return isCollectionMode(m_ctx->settings.mode)
                   ? tr("Chain-of-custody information stored in the case record and report.")
                   : tr("Chain-of-custody information stored in the E01 header and the case record.");
    }
    void enterPage() override;
    bool commitPage() override;

private:
    QLineEdit *m_case;
    QLineEdit *m_evidence;
    QLineEdit *m_examiner;
    QLineEdit *m_entity;
    QLineEdit *m_description;
    QLineEdit *m_primarySerial;
    QLineEdit *m_primaryModel;
    QLabel *m_primaryHint;
    QPlainTextEdit *m_notes;
    QString m_lastAutoSerial;
    QString m_lastAutoModel;
};

// ---------------------------------------------------------------------------
class ReviewPage : public WizardPage {
    Q_OBJECT
public:
    explicit ReviewPage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Review"); }
    QString subtitle() const override { return tr("Check everything before the acquisition starts."); }
    void enterPage() override;
    bool commitPage() override;

private:
    QTextBrowser *m_summary;
    QCheckBox *m_confirm;
};

// ---------------------------------------------------------------------------
class AcquirePage : public WizardPage {
    Q_OBJECT
public:
    explicit AcquirePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return isCollectionMode(m_ctx->settings.mode) ? tr("Collecting") : tr("Acquiring"); }
    QString subtitle() const override { return tr("Do not disconnect the source or destination drive."); }
    void attach(EngineBase *engine);
    void reset();
    void setMap(std::shared_ptr<SectorMap> map);
    void stopLive();

signals:
    void cancelRequested();

private slots:
    void onPhase(int phase, const QString &label);
    void onProgress(quint64 done, quint64 total, double bps);
    void onBadSectors(quint64 count);
    void onItem(const QString &current, int done, int total, int failed);
    void onLog(const QString &line);

private:
    QLabel *m_phase;
    QGroupBox *m_mapBox;
    SectorMapWidget *m_map;
    QGroupBox *m_itemBox;
    QProgressBar *m_itemBar;
    QLabel *m_current;
    QLabel *m_percent;
    QLabel *m_done;
    QLabel *m_speed;
    QLabel *m_elapsed;
    QLabel *m_eta;
    QLabel *m_bad;
    QLabel *m_badCaption;
    QPlainTextEdit *m_log;
    QPushButton *m_cancel;
    qint64 m_startMs = 0;
};

// ---------------------------------------------------------------------------
class FinishPage : public WizardPage {
    Q_OBJECT
public:
    explicit FinishPage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Complete"); }
    QString subtitle() const override { return tr("Summary."); }
    void enterPage() override;

signals:
    void newAcquisition();

private:
    QLabel *m_banner;
    QGroupBox *m_mapBox;
    SectorMapWidget *m_map;
    QGroupBox *m_hashBox;
    QTableWidget *m_hashes;
    QPlainTextEdit *m_files;
    QPushButton *m_openPdf;
    QPushButton *m_openHtml;
};

} // namespace dfir

Q_DECLARE_METATYPE(dfir::AcquisitionMode)
