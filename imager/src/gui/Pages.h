// Wizard pages of the Imager.
#pragma once

#include "core/Types.h"

#include <QWidget>

#include <memory>
#include <optional>

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QProgressBar;
class QPushButton;
class QSpinBox;
class QTableWidget;
class QTextBrowser;

namespace dfir {

class AcquisitionEngine;
class SectorMap;
class SectorMapWidget;

// State shared by all pages.
struct WizardContext {
    AcquisitionSettings settings;
    QVector<DeviceInfo> disks;                  // last enumeration
    std::optional<DeviceInfo> destinationDisk;  // disk holding the destination folder
    AcquisitionResult result;
    std::shared_ptr<SectorMap> map;             // sector map of the last acquisition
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
class SourcePage : public WizardPage {
    Q_OBJECT
public:
    explicit SourcePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Select source"); }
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

// ---------------------------------------------------------------------------
class DestinationPage : public WizardPage {
    Q_OBJECT
public:
    explicit DestinationPage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Destination & format"); }
    QString subtitle() const override { return tr("Where the image is written and how it is stored."); }
    void enterPage() override;
    bool commitPage() override;

private slots:
    void browse();
    void updateInfo();
    void formatChanged();

private:
    ImageFormat currentFormat() const;
    QLineEdit *m_dir;
    QLineEdit *m_base;
    QComboBox *m_format;
    QComboBox *m_compression;
    QSpinBox *m_segment;
    QCheckBox *m_sha256;
    QCheckBox *m_verify;
    QSpinBox *m_retries;
    QCheckBox *m_kernelRo;
    QLabel *m_info;
};

// ---------------------------------------------------------------------------
class CasePage : public WizardPage {
    Q_OBJECT
public:
    explicit CasePage(WizardContext *ctx, QWidget *parent = nullptr);
    QString title() const override { return tr("Case details"); }
    QString subtitle() const override { return tr("Chain-of-custody information stored in the E01 header and the case record."); }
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
    QString title() const override { return tr("Acquiring"); }
    QString subtitle() const override { return tr("Do not disconnect the source or destination drive."); }
    void attach(AcquisitionEngine *engine);
    void reset();
    void setMap(std::shared_ptr<SectorMap> map);
    void stopLive();

signals:
    void cancelRequested();

private slots:
    void onPhase(int phase, const QString &label);
    void onProgress(quint64 done, quint64 total, double bps);
    void onBadSectors(quint64 count);
    void onLog(const QString &line);

private:
    QLabel *m_phase;
    SectorMapWidget *m_map;
    QLabel *m_percent;
    QLabel *m_done;
    QLabel *m_speed;
    QLabel *m_elapsed;
    QLabel *m_eta;
    QLabel *m_bad;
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
    QString subtitle() const override { return tr("Acquisition summary."); }
    void enterPage() override;

signals:
    void newAcquisition();

private:
    QLabel *m_banner;
    SectorMapWidget *m_map;
    QTableWidget *m_hashes;
    QPlainTextEdit *m_files;
    QPushButton *m_openPdf;
    QPushButton *m_openHtml;
};

} // namespace dfir
