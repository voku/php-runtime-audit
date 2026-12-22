/*
 * The standalone php-runtime-audit executable: a static PHP (embed SAPI) that runs the PHAR it
 * contains. It reads no php.ini and writes no temporary files. Built by tools/build-standalone.sh.
 */
#include <sapi/embed/php_embed.h>
#include <main/php_memory_streams.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

/* PHP recognises a PHAR by ".phar" in its path. Nobody can create a file or symlink in /proc. */
#define EMBEDDED_PHAR_PATH "/proc/php-runtime-audit.phar"

__asm__(
    ".pushsection .rodata\n"
    "embedded_phar:\n"
    ".incbin \"php-runtime-audit.phar\"\n"
    "embedded_phar_end:\n"
    ".popsection\n"
);
extern const char embedded_phar[] __attribute__((visibility("hidden")));
extern const char embedded_phar_end[] __attribute__((visibility("hidden")));

static const php_stream_wrapper_ops *plain_files_ops;
static php_stream_wrapper_ops plain_files_and_phar_ops;

/* Opens the embedded PHAR from memory and leaves every other path to PHP. */
static php_stream *open_plain_file(php_stream_wrapper *wrapper, const char *filename, const char *mode, int options,
    zend_string **opened_path, php_stream_context *context STREAMS_DC)
{
    if (strcmp(filename, EMBEDDED_PHAR_PATH) != 0) {
        return plain_files_ops->stream_opener(wrapper, filename, mode, options, opened_path, context STREAMS_REL_CC);
    }
    if (mode[0] != 'r' || strchr(mode, '+') != NULL) {
        return NULL;
    }

    zend_string *data = zend_string_init(embedded_phar, (size_t) (embedded_phar_end - embedded_phar), 0);
    php_stream *stream = php_stream_memory_open(TEMP_STREAM_READONLY, data);
    zend_string_release(data);
    if (stream != NULL && opened_path != NULL) {
        *opened_path = zend_string_init(EMBEDDED_PHAR_PATH, strlen(EMBEDDED_PHAR_PATH), 0);
    }

    return stream;
}

static bool php_reported_a_problem = false;

/*
 * The audit writes its output to the STDOUT stream, so only PHP's own messages arrive here, such as
 * "No space left on device". They must neither get into the JSON nor end in a successful exit.
 */
static size_t write_php_message(const char *message, size_t length)
{
    php_reported_a_problem = true;
    fwrite(message, 1, length, stderr);

    return length;
}

int main(int argc, char **argv)
{
    plain_files_ops = php_plain_files_wrapper.wops;
    plain_files_and_phar_ops = *plain_files_ops;
    plain_files_and_phar_ops.stream_opener = open_plain_file;
    php_plain_files_wrapper.wops = &plain_files_and_phar_ops;

    /* The PHAR runs only from the command line, and the host's php.ini must not affect the audit. */
    php_embed_module.name = "cli";
    php_embed_module.php_ini_ignore = 1;
    php_embed_module.ub_write = write_php_message;
    if (php_embed_init(argc, argv) == FAILURE) {
        fputs("php-runtime-audit: the built-in PHP could not be started\n", stderr);
        return 1;
    }

    zend_first_try {
        zend_file_handle script;

        /* Only PHP's own CLI defines these constants. A closed stream gives false, which the audit rejects. */
        zend_eval_string(
            "define('STDIN', @fopen('php://stdin', 'r'));"
            "define('STDOUT', @fopen('php://stdout', 'w'));"
            "define('STDERR', @fopen('php://stderr', 'w'));"
            "define('PHP_RUNTIME_AUDIT_STANDALONE', true);",
            NULL,
            "php-runtime-audit startup"
        );
        zend_stream_init_filename(&script, EMBEDDED_PHAR_PATH);
        script.primary_script = 1;
        CG(skip_shebang) = 1;
        php_execute_script(&script);
        zend_destroy_file_handle(&script);
    } zend_end_try();
    /* Shutdown functions and destructors run here and can still change the exit status. */
    php_embed_shutdown();

    return EG(exit_status) == 0 && php_reported_a_problem ? 255 : EG(exit_status);
}
