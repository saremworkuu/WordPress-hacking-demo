<?php
/**
 * A06:2021 - Vulnerable and Outdated Components (Placeholder Module).
 *
 * Install a separate, intentionally pinned old plugin via WP-CLI for hands-on CVE testing.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_shortcode( 'nordwind_a06_status', 'wp_owasp_a06_status_shortcode' );

/**
 * Shortcode [nordwind_a06_status] showing installed plugins and A06 fingerprinting guidance.
 */
function wp_owasp_a06_status_shortcode(): string {
	if ( ! function_exists( 'get_plugins' ) ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
	}

	$plugins = get_plugins();

	ob_start();
	?>
	<div class="wp-owasp-a06">
		<h3>A06: Component Inventory (Placeholder)</h3>
		<?php if ( wp_owasp_is_fixed( 'A06' ) ) : ?>
			<?php // FIX: Enforce update-monitoring policy and remind admins to update or remove outdated plugins. ?>
			<p><strong>Fixed Policy Active:</strong> Run <code>wp plugin update --all</code> and remove unused plugins. Monitor WPScan / Patchstack advisories.</p>
		<?php else : ?>
			<?php // VULNERABLE: Placeholder for a separately installed outdated plugin with a known CVE. ?>
			<p><strong>Placeholder Mode:</strong> Install an old plugin version separately (e.g. <code>wp plugin install &lt;slug&gt; --version=&lt;old&gt; --activate</code>), fingerprint its <code>readme.txt</code> Stable tag, and look up matching CVEs in NVD/WPScan.</p>
		<?php endif; ?>
		<ul>
			<?php foreach ( $plugins as $path => $info ) : ?>
				<li><?php echo esc_html( $info['Name'] . ' v' . $info['Version'] ); ?></li>
			<?php endforeach; ?>
		</ul>
	</div>
	<?php
	return (string) ob_get_clean();
}
