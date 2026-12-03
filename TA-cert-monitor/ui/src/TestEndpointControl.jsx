import React, { useCallback, useEffect, useState } from 'react';
import { createRoot } from 'react-dom/client';
import styled from 'styled-components';
import Button from '@splunk/react-ui/Button';
import Message from '@splunk/react-ui/Message';
import WaitSpinner from '@splunk/react-ui/WaitSpinner';
import { defaultFetchInit } from '@splunk/splunk-utils/fetch';
import { getThemeOptions, getUserTheme } from '@splunk/splunk-utils/themes';
import { createRESTURL } from '@splunk/splunk-utils/url';
import { SplunkThemeProvider, variables } from '@splunk/themes';

const Container = styled.div`
    display: flex;
    flex-direction: column;
    gap: ${variables.spacingSmall};
    width: 100%;
`;

const ActionRow = styled.div`
    display: flex;
    align-items: center;
    gap: ${variables.spacingSmall};
    flex-wrap: wrap;
`;

const LoadingRow = styled.span`
    display: inline-flex;
    align-items: center;
    gap: ${variables.spacingQuarter};
    font-size: ${variables.fontSizeSmall};
`;

const ResultWrap = styled.div`
    width: 100%;
`;

const DetailList = styled.div`
    display: flex;
    flex-direction: column;
    gap: ${variables.spacingQuarter};
    font-size: ${variables.fontSizeSmall};
`;

const DetailLabel = styled.strong`
    font-weight: ${variables.fontWeightSemiBold};
`;

function unwrapFieldValue(entry) {
    if (entry && typeof entry === 'object' && 'value' in entry) {
        return entry.value;
    }
    return entry;
}

function toBoolean(val) {
    if (typeof val === 'boolean') {
        return val;
    }
    const normalized = String(val ?? '').trim().toLowerCase();
    return normalized === 'true' || normalized === '1';
}

function detectFallbackColorScheme() {
    if (typeof document !== 'undefined') {
        const docTheme =
            document.documentElement?.dataset?.theme ||
            document.body?.dataset?.theme ||
            '';
        if (docTheme.toLowerCase().includes('dark')) {
            return 'dark';
        }
        if (docTheme.toLowerCase().includes('light')) {
            return 'light';
        }
    }
    if (
        typeof window !== 'undefined' &&
        typeof window.matchMedia === 'function' &&
        window.matchMedia('(prefers-color-scheme: dark)').matches
    ) {
        return 'dark';
    }
    return 'light';
}

function resolveMessageType(status) {
    switch (status) {
        case 'VALID':
            return 'success';
        case 'EXPIRING_WARNING':
            return 'warning';
        case 'EXPIRING_CRITICAL':
        case 'EXPIRED':
        case 'REVOKED':
        case 'UNTRUSTED_OR_EXPIRED':
        case 'HANDSHAKE_FAILURE':
        case 'TIMEOUT':
        case 'CONNECTION_REFUSED':
        case 'ERROR':
            return 'error';
        default:
            return 'info';
    }
}

function TestEndpointProbe({ globalConfig, util }) {
    const [themeState, setThemeState] = useState(() => ({
        colorScheme: detectFallbackColorScheme(),
        density: 'compact',
    }));
    const [loading, setLoading] = useState(false);
    const [probeResult, setProbeResult] = useState(null);
    const [probeError, setProbeError] = useState(null);

    useEffect(() => {
        let active = true;
        Promise.resolve()
            .then(() => getUserTheme())
            .then((userTheme) => {
                if (!active || !userTheme) {
                    return;
                }
                const opts = getThemeOptions(userTheme);
                if (opts?.colorScheme) {
                    setThemeState({
                        colorScheme: opts.colorScheme,
                        density: opts.density || 'compact',
                    });
                }
            })
            .catch(() => {
                // Keep detected DOM / prefers-color-scheme fallback
            });
        return () => {
            active = false;
        };
    }, []);

    const readFormValues = useCallback(
        () =>
            new Promise((resolve) => {
                if (!util || typeof util.setState !== 'function') {
                    resolve({});
                    return;
                }
                util.setState((prevState) => {
                    const formData = prevState?.data || {};
                    resolve({
                        target_host: unwrapFieldValue(formData.target_host),
                        port: unwrapFieldValue(formData.port),
                        sni: unwrapFieldValue(formData.sni),
                        timeout: unwrapFieldValue(formData.timeout),
                        verify_cert: unwrapFieldValue(formData.verify_cert),
                        audit_legacy_protocols: unwrapFieldValue(
                            formData.audit_legacy_protocols
                        ),
                    });
                    return null;
                });
            }),
        [util]
    );

    const handleTestEndpoint = useCallback(async () => {
        setProbeError(null);
        setProbeResult(null);

        const rawValues = await readFormValues();
        const targetHost = String(rawValues.target_host ?? '').trim();

        if (!targetHost) {
            setProbeError('Enter a Target Host / IP before running a connectivity test.');
            return;
        }

        const payload = {
            target_host: targetHost,
            port: rawValues.port ? Number(rawValues.port) : 443,
            sni: String(rawValues.sni ?? '').trim(),
            timeout: rawValues.timeout ? Number(rawValues.timeout) : 10,
            verify_cert: toBoolean(rawValues.verify_cert),
            audit_legacy_protocols: toBoolean(rawValues.audit_legacy_protocols),
        };

        const appName = globalConfig?.meta?.name || 'TA-cert-monitor';
        const url = createRESTURL('ta_cert_monitor_test_probe', {
            app: appName,
            sharing: 'app',
        });

        setLoading(true);
        try {
            const response = await fetch(url, {
                ...defaultFetchInit,
                method: 'POST',
                headers: {
                    ...(defaultFetchInit.headers || {}),
                    'Content-Type': 'application/json',
                },
                body: JSON.stringify(payload),
            });

            const responseData = await response.json().catch(() => null);
            if (!response.ok) {
                const detail =
                    responseData?.error ||
                    responseData?.messages?.[0]?.text ||
                    `Endpoint test failed with HTTP ${response.status}.`;
                setProbeError(detail);
                return;
            }

            setProbeResult(responseData);
        } catch (err) {
            setProbeError(err?.message || 'Unable to reach Splunk REST endpoint.');
        } finally {
            setLoading(false);
        }
    }, [globalConfig, readFormValues]);

    return (
        <SplunkThemeProvider
            family="enterprise"
            colorScheme={themeState.colorScheme}
            density={themeState.density}
        >
            <Container>
                <ActionRow>
                    <Button
                        appearance="secondary"
                        label={loading ? 'Testing Endpoint...' : 'Test Endpoint Now'}
                        disabled={loading}
                        onClick={handleTestEndpoint}
                    />
                    {loading && (
                        <LoadingRow role="status" aria-live="polite">
                            <WaitSpinner size="small" screenReaderText="" />
                            <span>Running TLS handshake...</span>
                        </LoadingRow>
                    )}
                </ActionRow>

                {probeError && (
                    <ResultWrap aria-live="polite">
                        <Message
                            appearance="fill"
                            type="error"
                            onRequestRemove={() => setProbeError(null)}
                        >
                            <Message.Title>Endpoint Test Failed</Message.Title>
                            <DetailList>
                                <span>{probeError}</span>
                            </DetailList>
                        </Message>
                    </ResultWrap>
                )}

                {probeResult && (
                    <ResultWrap aria-live="polite">
                        <Message
                            appearance="fill"
                            type={resolveMessageType(probeResult.status)}
                            onRequestRemove={() => setProbeResult(null)}
                        >
                            <Message.Title>
                                Status: {probeResult.status || 'UNKNOWN'}
                            </Message.Title>
                            <DetailList>
                                {probeResult.subject_cn && (
                                    <span>
                                        <DetailLabel>Subject CN: </DetailLabel>
                                        {probeResult.subject_cn}
                                    </span>
                                )}
                                {probeResult.days_remaining !== null &&
                                    probeResult.days_remaining !== undefined && (
                                        <span>
                                            <DetailLabel>Days Remaining: </DetailLabel>
                                            {probeResult.days_remaining}
                                        </span>
                                    )}
                                {probeResult.negotiated_tls_version && (
                                    <span>
                                        <DetailLabel>TLS Version: </DetailLabel>
                                        {probeResult.negotiated_tls_version}
                                    </span>
                                )}
                                {probeResult.error && (
                                    <span>
                                        <DetailLabel>Error: </DetailLabel>
                                        {probeResult.error}
                                    </span>
                                )}
                            </DetailList>
                        </Message>
                    </ResultWrap>
                )}
            </Container>
        </SplunkThemeProvider>
    );
}

export default class TestEndpointControl {
    constructor(globalConfig, el, data, setValue, util) {
        this.globalConfig = globalConfig;
        this.el = el;
        this.data = data;
        this.setValue = setValue;
        this.util = util;
        this._root = null;
    }

    render() {
        if (!this.el) {
            return;
        }
        if (!this._root) {
            this._root = createRoot(this.el);
        }
        this._root.render(
            <TestEndpointProbe globalConfig={this.globalConfig} util={this.util} />
        );
    }

    destroy() {
        if (this._root) {
            this._root.unmount();
            this._root = null;
        }
    }
}
