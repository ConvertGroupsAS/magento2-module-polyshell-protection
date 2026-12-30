<?php

declare(strict_types=1);

namespace Aregowe\PolyShellProtection\Test\Unit\Model;

use Magento\Framework\Exception\InputException;
use Aregowe\PolyShellProtection\Model\PolyglotFileDetector;
use PHPUnit\Framework\TestCase;

class PolyglotFileDetectorTest extends TestCase
{
    private PolyglotFileDetector $detector;

    protected function setUp(): void
    {
        $this->detector = new PolyglotFileDetector();
    }

    /**
     * Test that legitimate PNG files pass validation.
     */
    public function testLegitimatePngPasses(): void
    {
        $pngFile = base64_decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==');
        $this->detector->assertNotPolyglot($pngFile, 'test.png');
        $this->assertTrue(true); // No exception thrown
    }

    /**
     * Test that GIF89a with embedded PHP fails validation.
     */
    public function testPolyglotGifWithPhpFails(): void
    {
        $polyglotPayload = "GIF89a;<?php echo 409723*20; if(md5(\$_COOKIE[\"d\"])==\"a17028468cb2a870d460676d6d6da3ad63706778e3\"){eval(base64_decode(\$_REQUEST[\"id\"]));} ?>";
        
        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');
        
        $this->detector->assertNotPolyglot($polyglotPayload, 'index.php');
    }

    /**
     * Test that executable-code detection returns a generic user-facing message.
     */
    public function testPolyglotGifWithPhpReturnsGenericTranslatableMessage(): void
    {
        $polyglotPayload = "GIF89a;<?php system(\$_GET['cmd']); ?>";

        $this->expectException(InputException::class);
        $this->expectExceptionMessage(
            'Uploaded file contains executable code and is not permitted for security reasons.'
        );

        $this->detector->assertNotPolyglot($polyglotPayload, 'shell.gif');
    }

    /**
     * Test that known beacon pattern is detected.
     * Payload uses the beacon value without PHP tags so that the
     * ATTACK_SIGNATURES check fires before PHP_CODE_PATTERNS.
     */
    public function testBeaconSignatureDetected(): void
    {
        $beaconPayload = "GIF89a" . str_repeat("\x00", 100) . "echo 409723*20;";

        $this->expectException(InputException::class);
        $this->expectExceptionMessage('matches known malicious payload signature');

        $this->detector->assertNotPolyglot($beaconPayload, 'accesson.php');
    }

    /**
     * Test that known attack hash is detected.
     */
    public function testAttackHashDetected(): void
    {
        $attackPayload = "GIF89a" . "a17028468cb2a870d460676d6d6da3ad63706778e3";
        
        $this->expectException(InputException::class);
        $this->expectExceptionMessage('matches known malicious payload signature');
        
        $this->detector->assertNotPolyglot($attackPayload, 'shell.gif');
    }

    /**
     * Test that base64_decode pattern is detected.
     */
    public function testBase64DecodePatternDetected(): void
    {
        $payload = "GIF87a" . "<?php eval(base64_decode(\$_REQUEST['cmd']));";
        
        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');
        
        $this->detector->assertNotPolyglot($payload, 'shell.gif');
    }

    /**
     * Test that socket operations are detected.
     * PNG signature must include the leading \x89 byte.
     */
    public function testSocketCreationDetected(): void
    {
        $payload = "\x89PNG\r\n\x1a\n" . "<?php \$sock = fsockopen(\$host, 80); socket_create();";

        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');

        $this->detector->assertNotPolyglot($payload, 'reverse.png');
    }

    /**
     * Valid JPEG binary containing short '/e"' bytes must not be blocked
     * without PHP opening markers.
     */
    public function testJpegBinaryWithShortDeprecatedModifierTokenPassesWithoutPhpOpenTag(): void
    {
        $payload = "\xFF\xD8\xFF" . random_bytes(16) . '/e"' . random_bytes(32);

        $this->detector->assertNotPolyglot($payload, 'product.jpg');
        $this->assertTrue(true);
    }

    /**
     * JPEG binary with PHP opening marker and executable pattern must fail.
     */
    public function testJpegBinaryWithPhpOpenTagAndExecutablePatternFails(): void
    {
        $payload = "\xFF\xD8\xFF" . random_bytes(8) . "<?php system(\$_GET['cmd']);";

        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');

        $this->detector->assertNotPolyglot($payload, 'exploit.jpg');
    }

    /**
     * An image with a PHP opening tag must fail even when the code after the tag
     * uses none of the listed functions (scanner markers such as "echo 2*1337").
     *
     * @dataProvider imageWithPhpOpeningTagProvider
     */
    public function testImageWithPhpOpeningTagFailsWithoutListedFunction(string $payload, string $filename): void
    {
        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');

        $this->detector->assertNotPolyglot($payload, $filename);
    }

    /**
     * @return array<string, array{string, string}>
     */
    public static function imageWithPhpOpeningTagProvider(): array
    {
        return [
            'echo of a marker after a PNG signature' => [
                "\x89PNG\r\n\x1a\n<?php echo 'MARKER:'.(2*1337); ?>",
                'marker.png',
            ],
            'upper-case tag followed by a newline' => ["GIF89a;<?PHP\necho 1;", 'marker.gif'],
            'tag followed by a tab' => ["\xFF\xD8\xFF\xE0<?php\tprint 1;", 'marker.jpg'],
            'tag followed by a parenthesis' => ["\x89PNG\r\n\x1a\n<?php(print 1);", 'marker.png'],
            'tag followed by a Windows line ending' => ["GIF89a;<?php\r\necho 1;", 'marker.gif'],
            'tag split by NUL bytes' => ["GIF89a;<\x00?\x00p\x00h\x00p\x00 \x00echo 1;", 'marker.gif'],
            'tag and one space as the last bytes of the file' => ["\xFF\xD8\xFF\xE0<?php ", 'marker.jpg'],
        ];
    }

    /**
     * A tag that is the very last bytes of the file has no code after it, so the image must pass.
     */
    public function testImageEndingWithPhpOpeningTagAndNothingElsePasses(): void
    {
        $payload = "\xFF\xD8\xFF\xE0<?php";

        $this->detector->assertNotPolyglot($payload, 'product.jpg');
        $this->assertTrue(true);
    }

    /**
     * assert( and $_GET are broad patterns: they stay ignored without a PHP opening marker.
     */
    public function testAssertAndGetPatternsWithoutPhpOpeningMarkerPass(): void
    {
        $payload = "GIF89a;assert(\$_GET['c'])";

        $this->detector->assertNotPolyglot($payload, 'product.gif');
        $this->assertTrue(true);
    }

    /**
     * A short echo tag that reads $_GET must fail like the other request superglobals.
     */
    public function testShortEchoTagReadingGetSuperglobalFails(): void
    {
        $payload = "GIF89a;<?=\$_GET['c']?>";

        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');

        $this->detector->assertNotPolyglot($payload, 'marker.gif');
    }

    /**
     * assert() evaluates a string argument as code on PHP 7.
     */
    public function testShortEchoTagCallingAssertFails(): void
    {
        $payload = "GIF89a;<?=assert(\$_SERVER['HTTP_X'])?>";

        $this->expectException(InputException::class);
        $this->expectExceptionMessage('Uploaded file contains executable code');

        $this->detector->assertNotPolyglot($payload, 'marker.gif');
    }

    /**
     * Compressed image data holds "<?=" and "<?php" byte runs by chance:
     * with no whitespace, parenthesis or listed function after them the image must pass.
     */
    public function testJpegBinaryWithOpeningTagBytesAndNoCodePasses(): void
    {
        $payload = "\xFF\xD8\xFF\xE0" . "\x12<?=\x9A\xC4" . "\x07<?php\xB1\x00\x5C" . "\xFF\xD9";

        $this->detector->assertNotPolyglot($payload, 'product.jpg');
        $this->assertTrue(true);
    }

    /**
     * Non-image files are intentionally out of scope for this detector.
     */
    public function testNonImageContentRemainsUnchangedAndPassesThrough(): void
    {
        $nonImagePayload = "<?php system(\$_GET['cmd']);";

        $this->detector->assertNotPolyglot($nonImagePayload, 'shell.php');
        $this->assertTrue(true);
    }
}
