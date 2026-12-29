<?php

declare(strict_types=1);

namespace Aregowe\PolyShellProtection\Model;

use Magento\Framework\Exception\InputException;

class PolyglotFileDetector
{
    /**
     * Magic bytes (file signatures) for legitimate image formats.
     * Maps signature to format description.
     *
     * @var array<string, string>
     */
    private const IMAGE_SIGNATURES = [
        "\x89PNG\r\n\x1a\n" => 'PNG',
        "GIF87a" => 'GIF87a',
        "GIF89a" => 'GIF89a',
        "\xFF\xD8\xFF" => 'JPEG',
        "RIFF" => 'RIFF/WAVE/AVI',
        "\x00\x00\x01\x00" => 'ICO',
        "\x00\x00\x02\x00" => 'CUR',
        "BM" => 'BMP',
    ];

    /**
     * Dangerous PHP patterns that indicate code injection in image files.
     *
     * @var array<string>
     */
    private const PHP_CODE_PATTERNS = [
        'eval(',
        'assert(',
        'base64_decode',
        'system(',
        'exec(',
        'passthru(',
        'shell_exec(',
        'proc_open(',
        'popen(',
        'fsockopen(',
        'socket_create(',
        'fopen(',
        '@copy',
        '$_FILES',
        '$_GET',
        '$_REQUEST',
        '$_COOKIE',
        '$_POST',
        'md5_file',
        'hash_equals',
        'ob_start',
        'ob_get_clean',
        'strip_tags',
        'preg_replace',
        '/e"',  // Deprecated /e modifier, evaluated only after PHP opening marker is present
    ];

    /**
     * PHP opening tag followed by whitespace or a parenthesis. Unlike the bare "<?" or "<?=" bytes,
     * this sequence does not occur by chance in compressed image data. PHP itself opens the tag only
     * before whitespace; the parenthesis form is included because file scanners flag it as well.
     *
     * @var string
     */
    private const PHP_OPENING_TAG_PATTERN = '/<\?php[\s(]/i';

    /**
     * Known beacon/signature patterns from active PolyShell campaigns.
     *
     * @var array<string>
     */
    private const ATTACK_SIGNATURES = [
        '409723*20',           // Common beacon in PolyShell payloads
        '8194460',             // Result of 409723*20; used as fingerprint
        'a17028468cb2a870d460676d6d6da3ad63706778e3',  // Cookie auth hash (first variant)
        '4009d3fa8132195a2dab4dfa3affc8d2',            // Double-MD5 hash (second variant)
        '17028f487cb2a84607646da3ad3878ec',            // accesson.php variant hash
    ];

    /**
     * Detect polyglot files: images with embedded PHP code.
     *
     * @param resource|string $fileContent Raw file content or readable stream
     * @param string|null $filename For context in error messages
     * @throws InputException
     */
    public function assertNotPolyglot($fileContent, ?string $filename = null): void
    {
        // Limit stream reads to 100 MB to prevent memory exhaustion on oversized payloads.
        $binary = is_resource($fileContent)
            ? stream_get_contents($fileContent, 100 * 1024 * 1024)
            : $fileContent;

        if (!is_string($binary) || strlen($binary) === 0) {
            throw new InputException(__('Failed to read uploaded file content for security validation.'));
        }

        // Check if file starts with image signature
        $isImageFile = $this->startsWithImageSignature($binary);
        if (!$isImageFile) {
            // Not an image, proceed with other checks
            return;
        }

        // File is (or claims to be) an image. Scan for embedded PHP code.
        $this->assertNoEmbeddedCode($binary, $filename);
    }

    /**
     * Check if binary content starts with known image file signature.
     * This is intentionally permissive (to catch polyglots) but returns early
     * if not an image at all.
     *
     * @param string $binary
     * @return bool
     */
    private function startsWithImageSignature(string $binary): bool
    {
        foreach (self::IMAGE_SIGNATURES as $signature => $_format) {
            if (strpos($binary, $signature) === 0) {
                return true;
            }
        }

        return false;
    }

    /**
     * Scan file content for dangerous PHP patterns and attack signatures.
     *
     * @param string $binary
     * @param string|null $filename
     * @throws InputException
     */
    private function assertNoEmbeddedCode(string $binary, ?string $filename): void
    {
        $content = $binary;

        // Convert binary to searchable format (handle null bytes gracefully)
        $contentSearchable = str_replace("\x00", '', $content);

        // An unambiguous PHP opening tag makes the image a polyglot whatever code follows it.
        $this->assertNoPhpOpeningTag($contentSearchable);

        // Keep campaign signatures always active; these are specific and low-noise.
        $this->assertNoKnownAttackSignatures($contentSearchable);

        // Only evaluate broad PHP execution patterns if a PHP opening marker exists.
        // This prevents false positives from short byte sequences in valid image binaries.
        if ($this->containsPhpOpeningMarker($contentSearchable)) {
            $this->assertNoPhpExecutionPatterns($contentSearchable);
        }
    }

    /**
     * @throws InputException
     */
    private function assertNoPhpOpeningTag(string $content): void
    {
        // preg_match() returns false on a PCRE error: fail closed.
        if (preg_match(self::PHP_OPENING_TAG_PATTERN, $content) !== 0) {
            throw new InputException(
                __('Uploaded file contains executable code and is not permitted for security reasons.')
            );
        }
    }

    private function containsPhpOpeningMarker(string $content): bool
    {
        if (stripos($content, '<?php') !== false || stripos($content, '<?=') !== false) {
            return true;
        }

        $shortOpenTagPosition = stripos($content, '<?');
        if ($shortOpenTagPosition === false) {
            return false;
        }

        // Do not treat an XML declaration as executable PHP context.
        return stripos(substr($content, $shortOpenTagPosition, 5), '<?xml') !== 0;
    }

    /**
     * @throws InputException
     */
    private function assertNoPhpExecutionPatterns(string $content): void
    {
        foreach (self::PHP_CODE_PATTERNS as $pattern) {
            if (stripos($content, $pattern) !== false) {
                throw new InputException(
                    __('Uploaded file contains executable code and is not permitted for security reasons.')
                );
            }
        }
    }

    /**
     * @throws InputException
     */
    private function assertNoKnownAttackSignatures(string $content): void
    {
        foreach (self::ATTACK_SIGNATURES as $signature) {
            if (stripos($content, $signature) !== false) {
                throw new InputException(
                    __('Uploaded file matches known malicious payload signature.')
                );
            }
        }
    }
}
