"""Oturum görüntüleyicileri: Timeline + Attack Graph (statik HTML) ve
Policy Studio (yerel sunucu, anlık replay önizlemesi).

Katman kuralı: ui/ salt görüntüleyici/önizleyicidir — core şemalarını,
proxy.events zincir doğrulayıcısını (ve studio için proxy.replay +
inspector.suggest saf motorlarını) kullanır; iş mantığı içermez.
"""
