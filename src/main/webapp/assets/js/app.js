(function () {
    'use strict';

    var MAX_UPLOAD_BYTES = 10 * 1024 * 1024;
    var OVERSIZED_FILE_MSG = '선택한 파일 크기가 최대 허용 용량(10MB)을 초과했습니다. 10MB 이하의 로그 파일을 선택해 주세요.';

    function initConfirmForms() {
        document.addEventListener('submit', function (event) {
            var form = event.target;
            if (!form || !form.matches || !form.matches('form[data-confirm]')) {
                return;
            }
            var message = form.getAttribute('data-confirm');
            if (message && !window.confirm(message)) {
                event.preventDefault();
            }
        });
    }

    function copyTextFallback(text) {
        var area = document.createElement('textarea');
        area.value = text;
        area.setAttribute('readonly', '');
        area.style.position = 'fixed';
        area.style.left = '-9999px';
        document.body.appendChild(area);
        area.select();
        try {
            document.execCommand('copy');
        } finally {
            document.body.removeChild(area);
        }
    }

    function initCopyButtons() {
        document.addEventListener('click', function (event) {
            var btn = event.target.closest ? event.target.closest('[data-copy-target]') : null;
            if (!btn) {
                return;
            }
            var selector = btn.getAttribute('data-copy-target');
            var target = selector ? document.querySelector(selector) : null;
            if (!target) {
                return;
            }
            var text = (target.textContent || '').trim();
            if (!text || text === '-') {
                return;
            }
            var originalLabel = btn.getAttribute('data-original-label') || btn.textContent;
            btn.setAttribute('data-original-label', originalLabel);

            function markCopied() {
                btn.textContent = '복사 완료';
                if (btn._copyTimer) {
                    window.clearTimeout(btn._copyTimer);
                }
                btn._copyTimer = window.setTimeout(function () {
                    btn.textContent = originalLabel;
                }, 1800);
            }

            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(text).then(markCopied).catch(function () {
                    copyTextFallback(text);
                    markCopied();
                });
            } else {
                copyTextFallback(text);
                markCopied();
            }
        });
    }

    function initHistoryBackButtons() {
        document.addEventListener('click', function (event) {
            var btn = event.target.closest ? event.target.closest('[data-history-back]') : null;
            if (!btn) {
                return;
            }
            if (window.history.length > 1) {
                window.history.back();
            } else {
                var fallback = btn.getAttribute('data-fallback-url');
                if (fallback) {
                    window.location.href = fallback;
                }
            }
        });
    }

    function initQuickIpButtons() {
        var input = document.getElementById('ipLookupInput');
        if (!input) {
            return;
        }
        document.querySelectorAll('.lt-quick-ip').forEach(function (btn) {
            btn.addEventListener('click', function () {
                input.value = btn.getAttribute('data-ip') || '';
                input.focus();
            });
        });
    }

    function initCaseCreateForm() {
        var sampleBtn = document.getElementById('loadSampleBtn');
        var logText = document.getElementById('logText');
        var logFile = document.getElementById('logFile');
        var titleInput = document.getElementById('title');
        var statusMsg = document.getElementById('sampleStatusMsg');
        var form = document.getElementById('caseCreateForm');
        var clientAlert = document.getElementById('clientValidationAlert');
        var submitBtn = document.getElementById('submitAnalyzeBtn');
        var spinner = document.getElementById('submitSpinner');
        var btnText = document.getElementById('submitBtnText');

        function setValidationAlert(message) {
            if (!clientAlert) {
                return;
            }
            if (message) {
                clientAlert.textContent = message;
                clientAlert.classList.remove('d-none');
            } else {
                clientAlert.classList.add('d-none');
            }
        }

        function isSelectedFileOversized() {
            return Boolean(logFile && logFile.files && logFile.files.length > 0 && logFile.files[0].size > MAX_UPLOAD_BYTES);
        }

        if (sampleBtn && logText) {
            var originalSampleLabel = sampleBtn.textContent.trim() || '예시 로그 불러오기';
            sampleBtn.addEventListener('click', function () {
                var sampleUrl = sampleBtn.getAttribute('data-sample-url');
                if (!sampleUrl) {
                    return;
                }
                sampleBtn.disabled = true;
                sampleBtn.textContent = '불러오는 중...';
                fetch(sampleUrl, { headers: { 'Accept': 'text/plain' } })
                    .then(function (res) {
                        if (!res.ok) {
                            throw new Error('HTTP ' + res.status);
                        }
                        return res.text();
                    })
                    .then(function (text) {
                        logText.value = text;
                        if (logFile) {
                            logFile.value = '';
                        }
                        setValidationAlert('');
                        if (titleInput && !titleInput.value.trim()) {
                            titleInput.value = '예시 웹서버 접속 기록 보안 점검';
                        }
                        if (statusMsg) {
                            var lineCount = text.split(/\r?\n/).filter(function (line) {
                                return line.trim().length > 0;
                            }).length;
                            statusMsg.textContent = '예시 로그 ' + lineCount + '줄을 불러왔습니다. "로그 점검 시작"을 눌러 결과를 확인하세요.';
                            statusMsg.className = 'small mt-2 text-secondary fw-medium';
                        }
                    })
                    .catch(function () {
                        if (statusMsg) {
                            statusMsg.textContent = '예시 로그를 불러오지 못했습니다. 다시 시도해 주세요.';
                            statusMsg.className = 'small mt-2 text-danger';
                        }
                    })
                    .finally(function () {
                        sampleBtn.disabled = false;
                        sampleBtn.textContent = originalSampleLabel;
                    });
            });
        }

        if (logFile) {
            logFile.addEventListener('change', function () {
                setValidationAlert(isSelectedFileOversized() ? OVERSIZED_FILE_MSG : '');
            });
        }

        if (form && submitBtn) {
            form.addEventListener('submit', function (event) {
                var hasFile = Boolean(logFile && logFile.files && logFile.files.length > 0);
                var hasText = Boolean(logText && logText.value.trim().length > 0);
                if (isSelectedFileOversized()) {
                    event.preventDefault();
                    setValidationAlert(OVERSIZED_FILE_MSG);
                    logFile.focus();
                    return;
                }
                if (!hasFile && !hasText) {
                    event.preventDefault();
                    setValidationAlert('점검할 로그 파일을 선택하거나 접속 기록 내용을 붙여 넣어 주세요.');
                    if (logText) {
                        logText.focus();
                    }
                    return;
                }
                setValidationAlert('');
                submitBtn.disabled = true;
                if (spinner) {
                    spinner.classList.remove('d-none');
                }
                if (btnText) {
                    btnText.textContent = '접속 기록 점검 및 위험 IP 확인 중...';
                }
            });
        }
    }

    function initLoadingForms() {
        document.querySelectorAll('form[data-loading-form]').forEach(function (form) {
            form.addEventListener('submit', function (event) {
                if (event.defaultPrevented) {
                    return;
                }
                var btn = form.querySelector('button[type="submit"]');
                if (!btn || btn.disabled) {
                    return;
                }
                if (!btn.getAttribute('data-original-label')) {
                    btn.setAttribute('data-original-label', btn.textContent);
                }
                btn.disabled = true;
                btn.textContent = btn.getAttribute('data-loading-label') || '처리 중...';
            });
        });
    }

    function resetSubmitButtons() {
        var submitBtn = document.getElementById('submitAnalyzeBtn');
        var spinner = document.getElementById('submitSpinner');
        var btnText = document.getElementById('submitBtnText');
        if (submitBtn) {
            submitBtn.disabled = false;
        }
        if (spinner) {
            spinner.classList.add('d-none');
        }
        if (btnText) {
            btnText.textContent = btnText.dataset.defaultLabel || '로그 점검 시작';
        }
        document.querySelectorAll('form[data-loading-form] button[type="submit"]').forEach(function (btn) {
            btn.disabled = false;
            var orig = btn.getAttribute('data-original-label');
            if (orig) {
                btn.textContent = orig;
            }
        });
    }

    function parseJsonScript(id) {
        var el = document.getElementById(id);
        if (!el || !el.textContent) {
            return null;
        }
        try {
            return JSON.parse(el.textContent);
        } catch (e) {
            return null;
        }
    }

    function mountChart(canvas, config) {
        if (!canvas || typeof Chart === 'undefined') {
            return;
        }
        if (typeof Chart.getChart === 'function') {
            var existing = Chart.getChart(canvas);
            if (existing) {
                existing.destroy();
            }
        }
        new Chart(canvas, config);
    }

    function chartTooltipConfig() {
        return {
            backgroundColor: '#18181B',
            titleColor: '#FFFFFF',
            bodyColor: '#F4F4F5',
            padding: 10,
            cornerRadius: 6,
            boxPadding: 4
        };
    }

    function buildVerticalBarOptions(maxXTicks) {
        var xTicks = { color: '#71717A', font: { size: 11 } };
        if (maxXTicks) {
            xTicks.maxTicksLimit = maxXTicks;
        }
        return {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: { display: false },
                tooltip: chartTooltipConfig()
            },
            scales: {
                y: {
                    beginAtZero: true,
                    ticks: { precision: 0, color: '#71717A', font: { size: 11 } },
                    grid: { color: '#F1F5F9' },
                    border: { display: false, dash: [3, 3] }
                },
                x: {
                    ticks: xTicks,
                    grid: { display: false },
                    border: { display: false }
                }
            }
        };
    }

    function initDashboardCharts() {
        if (typeof Chart === 'undefined') {
            return;
        }
        var data = parseJsonScript('dashboardChartData');
        if (!data) {
            return;
        }
        var palette = ['#1E293B', '#2563EB', '#475569', '#0284C7', '#64748B', '#0F766E', '#94A3B8', '#CBD5E1'];

        var attackEl = document.getElementById('attackTypeChart');
        if (attackEl && data.attackLabels && data.attackLabels.length > 0) {
            mountChart(attackEl, {
                type: 'doughnut',
                data: {
                    labels: data.attackLabels,
                    datasets: [{
                        data: data.attackValues,
                        backgroundColor: palette,
                        borderWidth: 1,
                        borderColor: '#FFFFFF'
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    cutout: '70%',
                    plugins: {
                        tooltip: chartTooltipConfig(),
                        legend: {
                            position: 'bottom',
                            labels: {
                                usePointStyle: true,
                                pointStyle: 'circle',
                                boxWidth: 7,
                                boxHeight: 7,
                                padding: 12,
                                color: '#3F3F46',
                                font: { size: 11.5 }
                            }
                        }
                    }
                }
            });
        }

        var countryEl = document.getElementById('countryChart');
        if (countryEl && data.countryLabels && data.countryLabels.length > 0) {
            mountChart(countryEl, {
                type: 'bar',
                data: {
                    labels: data.countryLabels,
                    datasets: [{
                        label: 'IP 수',
                        data: data.countryValues,
                        backgroundColor: '#334155',
                        hoverBackgroundColor: '#1E293B',
                        borderRadius: 4,
                        maxBarThickness: 20
                    }]
                },
                options: {
                    indexAxis: 'y',
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: { display: false },
                        tooltip: chartTooltipConfig()
                    },
                    scales: {
                        x: {
                            beginAtZero: true,
                            ticks: { precision: 0, color: '#71717A', font: { size: 11 } },
                            grid: { color: '#F1F5F9' },
                            border: { display: false, dash: [3, 3] }
                        },
                        y: {
                            ticks: { color: '#3F3F46', font: { size: 11.5 } },
                            grid: { display: false },
                            border: { display: false }
                        }
                    }
                }
            });
        }

        var hourlyEl = document.getElementById('hourlyChart');
        if (hourlyEl && data.hourlyLabels) {
            mountChart(hourlyEl, {
                type: 'bar',
                data: {
                    labels: data.hourlyLabels,
                    datasets: [{
                        label: '의심 요청',
                        data: data.hourlyValues,
                        backgroundColor: '#475569',
                        hoverBackgroundColor: '#334155',
                        borderRadius: 4,
                        maxBarThickness: 22
                    }]
                },
                options: buildVerticalBarOptions(8)
            });
        }
    }

    function initCaseHourlyChart() {
        var canvas = document.getElementById('caseHourlyChart');
        var data = parseJsonScript('caseHourlyChartData');
        if (!canvas || !data) {
            return;
        }
        mountChart(canvas, {
            type: 'bar',
            data: {
                labels: data.labels,
                datasets: [{
                    label: '의심 요청 수',
                    data: data.values,
                    backgroundColor: '#475569',
                    hoverBackgroundColor: '#334155',
                    borderRadius: 4,
                    maxBarThickness: 24
                }]
            },
            options: buildVerticalBarOptions(0)
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        initConfirmForms();
        initCopyButtons();
        initHistoryBackButtons();
        initQuickIpButtons();
        initCaseCreateForm();
        initLoadingForms();
        initDashboardCharts();
        initCaseHourlyChart();
    });

    window.addEventListener('pageshow', resetSubmitButtons);
})();
