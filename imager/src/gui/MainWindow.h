#pragma once

#include "Pages.h"

#include <QMainWindow>
#include <QPointer>

class QLabel;
class QListWidget;
class QPushButton;
class QStackedWidget;
class QThread;

namespace dfir {

class AcquisitionEngine;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

    // For tests / screenshots: direct access to wizard state and pages.
    WizardContext &context() { return m_ctx; }
    void showPage(int index) { goTo(index); }
    int currentPage() const;
    void startAcquisition();

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void next();
    void back();
    void onFinished(const dfir::AcquisitionResult &result);
    void newAcquisition();

private:
    enum PageIndex { PSource, PDestination, PCase, PReview, PAcquire, PFinish };
    QWidget *buildHeader();
    void goTo(int index);
    bool running() const { return m_thread != nullptr; }

    WizardContext m_ctx;
    QListWidget *m_steps = nullptr;
    QStackedWidget *m_stack = nullptr;
    QLabel *m_pageTitle = nullptr;
    QLabel *m_pageSubtitle = nullptr;
    QPushButton *m_back = nullptr;
    QPushButton *m_next = nullptr;
    QVector<WizardPage *> m_pages;
    AcquirePage *m_acquire = nullptr;
    FinishPage *m_finish = nullptr;

    QThread *m_thread = nullptr;
    QPointer<AcquisitionEngine> m_engine;
    bool m_closeAfterCancel = false;
};

} // namespace dfir
