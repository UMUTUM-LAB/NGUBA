package com.exemple.leurre;

import android.annotation.SuppressLint;
import android.app.Activity;
import android.os.Bundle;
import android.text.InputType;
import android.util.Log;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

/** Écran de connexion factice, pour essayer le remplissage automatique. Rien n'est envoyé. */
public class Connexion extends Activity {
    private static final String PAGE = "<!doctype html><meta name=viewport content='width=device-width'><style>body{margin:0;padding-top:100px}input{display:block;width:100%;height:60px;font-size:20px;box-sizing:border-box}</style>"
        + "<form><input type=email name=mail oninput=dire()><input type=password name=mot oninput=dire()></form>"
        + "<script>function dire(){var i=document.querySelectorAll('input');Leurre.dire(i[0].value+'/'+i[1].value)}</script>";

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        if (getIntent().getBooleanExtra("web", false)) {
            page();
            return;
        }
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setPadding(40, 220, 40, 0);
        EditText nom = champ(l, "champ-nom", InputType.TYPE_CLASS_TEXT);
        EditText mot = champ(l, "champ-mot", InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        Button entrer = new Button(this);
        entrer.setText("Entrer");
        entrer.setAllCaps(false);
        entrer.setOnClickListener(v -> {
            Log.i("leurre", "connexion " + nom.getText() + "/" + mot.getText());
            finish();
        });
        l.addView(entrer, 0);
        setContentView(l);
    }

    private EditText champ(LinearLayout l, String nom, int type) {
        EditText e = new EditText(this);
        e.setContentDescription(nom);
        e.setInputType(type);
        l.addView(e);
        return e;
    }

    @SuppressLint({"SetJavaScriptEnabled", "AddJavascriptInterface"})
    private void page() {
        WebView w = new WebView(this);
        w.getSettings().setJavaScriptEnabled(true);
        w.addJavascriptInterface(this, "Leurre");
        // Vraie adresse, réponse écrite ici : le navigateur intégré annonce exemple.org comme pour un site ouvert par un lien.
        // Un texte donné directement n'a plus d'adresse dans les versions récentes.
        w.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                byte[] t = "exemple.org".equals(r.getUrl().getHost()) && "/connexion".equals(r.getUrl().getPath()) ? PAGE.getBytes(StandardCharsets.UTF_8) : new byte[0];
                return new WebResourceResponse("text/html", "utf-8", new ByteArrayInputStream(t));
            }
        });
        w.loadUrl("https://exemple.org/connexion");
        setContentView(w);
    }

    @JavascriptInterface
    public void dire(String t) {
        Log.i("leurre", "page " + t);
    }
}
