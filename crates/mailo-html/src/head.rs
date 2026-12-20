//! The head block gsmail injects, byte for byte.

/// Meta tags, the Office settings and the MSO styles, starting with the
/// conversion sentinel.
pub(crate) const OUTLOOK_HEAD_TAGS: &[u8] = br#"
    <!--gsmail:outlook-->
    <meta charset="UTF-8">
    <meta http-equiv="Content-Type" content="text/html; charset=UTF-8">
    <!--[if gte mso 9]>
    <xml>
        <o:OfficeDocumentSettings>
            <o:AllowPNG/>
            <o:PixelsPerInch>96</o:PixelsPerInch>
        </o:OfficeDocumentSettings>
    </xml>
    <![endif]-->
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="format-detection" content="telephone=no, date=no, address=no, email=no">
    <meta name="x-apple-disable-message-reformatting">
    <meta name="color-scheme" content="light dark">
    <meta name="supported-color-schemes" content="light dark">
    <style type="text/css">
        :root {
            color-scheme: light dark;
            supported-color-schemes: light dark;
        }
        body, table, td, p, a { -ms-text-size-adjust: 100%; -webkit-text-size-adjust: 100%; }
        table, td { mso-table-lspace: 0pt; mso-table-rspace: 0pt; }
        img { -ms-interpolation-mode: bicubic; }
        img { border: 0; height: auto; line-height: 100%; outline: none; text-decoration: none; }
        table { border-collapse: collapse !important; }
        body { height: 100% !important; margin: 0 !important; padding: 0 !important; width: 100% !important; }
        p { margin: 1em 0; }
        td, p { mso-line-height-rule: exactly; }
        h1, h2, h3, h4, h5, h6 { display: block; margin: 0; padding: 0; }
        .ExternalClass { width: 100%; }
        .ExternalClass, .ExternalClass p, .ExternalClass span, .ExternalClass font, .ExternalClass td, .ExternalClass div { line-height: 100%; }
        #OutlookHolder { padding: 0; }
        
        /* Link fixes */
        a[x-apple-data-detectors] {
            color: inherit !important;
            text-decoration: none !important;
            font-size: inherit !important;
            font-family: inherit !important;
            font-weight: inherit !important;
            line-height: inherit !important;
        }
        span.MsoHyperlink { mso-style-priority: 99; color: inherit; }
        span.MsoHyperlinkFollowed { mso-style-priority: 99; color: inherit; }

        /* Emoji/Unicode fallback for Outlook 2016+ - Segoe UI Emoji renders emoji on Windows */
        .mso-emoji { font-family: 'Segoe UI Emoji', 'Segoe UI Symbol', Arial, sans-serif !important; }

        /* Font scaling fix */
        @media only screen and (min-width: 600px) {
            .templateContainer { width: 600px !important; }
        }
        /* Dark Mode */
        @media (prefers-color-scheme: dark) {
            .dark-mode-bg { background-color: #2d2d2d !important; }
            .dark-mode-text { color: #ffffff !important; }
        }
        [data-ogsc] .dark-mode-bg { background-color: #2d2d2d !important; }
        [data-ogsc] .dark-mode-text { color: #ffffff !important; }
    </style>
    <!--[if gte mso 9]>
    <style type="text/css">
        li { text-indent: -1em; } /* Fix list indentation in Outlook */
        table { border-collapse: collapse; }
    </style>
    <![endif]-->
"#;
