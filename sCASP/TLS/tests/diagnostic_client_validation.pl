?- client_accepts_server(
    cat(server,server_pk,enc(hash(server,server_pk),privk(ca))),
    enc(hash(transcript(cat(cr,exp(gen,client_x)),cat(sr,exp(gen,server_y)),cat(server,server_pk,enc(hash(server,server_pk),privk(ca))))),server_sk),
    hash(hash(finished,hash(dh_secret(client_x,server_y),'s hs traffic',cr,sr)),transcript(transcript(cat(cr,exp(gen,client_x)),cat(sr,exp(gen,server_y)),cat(server,server_pk,enc(hash(server,server_pk),privk(ca)))),enc(hash(transcript(cat(cr,exp(gen,client_x)),cat(sr,exp(gen,server_y)),cat(server,server_pk,enc(hash(server,server_pk),privk(ca))))),server_sk)))
).
