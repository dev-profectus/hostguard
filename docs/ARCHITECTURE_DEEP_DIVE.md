# Arquitetura do hostguard em detalhe

Este documento explica como o `hostguard` funciona por dentro e porque foi feito assim. Serve para estudar o código e para preparar entrevistas: cada secção diz o problema, a solução, onde está no código e as perguntas que costumam aparecer.

- [O problema e o modelo de ameaça](#o-problema-e-o-modelo-de-ameaça)
- [Visão geral](#visão-geral)
- [`rootfs.c`: ler um sistema de ficheiros hostil](#rootfsc-ler-um-sistema-de-ficheiros-hostil)
- [Parsers sem dependências](#parsers-sem-dependências)
- [Perfis](#perfis)
- [Determinismo byte a byte](#determinismo-byte-a-byte)
- [Memória, sanitizers e Valgrind](#memória-sanitizers-e-valgrind)
- [Perguntas de entrevista](#perguntas-de-entrevista)

---

## O problema e o modelo de ameaça

O `hostguard` corre como root e lê ficheiros que outra pessoa pode controlar. Há dois atacantes:

1. **Quem preparou a árvore de `--root`**, por exemplo uma imagem de contentor. Escolhe cada nome, link, modo e byte. Quer executar código, ler fora da árvore, esgotar a máquina ou injetar texto no terminal e nos relatórios.
2. **Um utilizador do sistema auditado.** Quer que uma regra diga `pass` sobre algo que lhe permite chegar a root.

Daqui saem quatro decisões que explicam quase todo o código:

| Decisão | Consequência |
| :--- | :--- |
| Só leitura | Não executa programas, não abre sockets e não escreve ficheiros. O CI confirma-o na lista de funções que o binário importa |
| Nunca `pass` por ignorância | O que não se consegue ler ou perceber é `error`, a auditoria fica incompleta e o programa sai com `3` |
| Tudo tem um limite | Tamanho dos ficheiros, includes, links, profundidade e número de achados. Passar um limite é um erro, não um resultado mais curto |
| Texto do sistema é hostil | Só chega ao relatório depois de escapado para esse formato |

---

## Visão geral

```text
main.c      opções da linha de comandos, baseline e código de saída
  └─ audit.c      uma função por regra: escolhe ficheiros, chama o parser e julga
       ├─ rootfs.c     abre, lê e percorre, sempre dentro da raiz
       ├─ parsers      sshconf, sudoers, passwd, netlisten, pam, modprobe, inetd, ...
       └─ findings.c   guarda achados e erros, com o ficheiro e a linha
  └─ baseline.c   separa o que já era conhecido do que é novo
  └─ report.c     texto, JSON, Markdown, SARIF e HTML
```

**Os parsers são funções puras.** Recebem um bloco de bytes e o seu tamanho e devolvem achados e erros. Não abrem ficheiros. Por isso testam-se com texto escrito no próprio teste, e podem ser atacados diretamente por um fuzzer.

**As regras são dados.** `rules.c` é uma tabela com o identificador, a severidade, o título, a correção, a explicação e as referências CIS e CWE. Os cinco relatórios, `--list-rules` e `--explain` usam a mesma tabela. `enum hg_rule_index` é o índice, e um teste confirma que a posição `n` tem o identificador `HG` seguido de `n + 1`.

**O resultado de uma regra** é sempre decidido por `hg_settle()`: há achados, é `fail`; não há, mas há erros, é `error`; não se aplica, é `skipped`; caso contrário, é `pass`. Uma regra que falhou e que também teve erros continua a contar como auditoria incompleta.

---

## `rootfs.c`: ler um sistema de ficheiros hostil

### Porque não basta juntar duas strings

A solução óbvia para `--root /mnt/imagem` seria abrir `"/mnt/imagem" + "/etc/shadow"`. Falha de três maneiras:

- **Links absolutos.** Se na imagem `/etc` for um link para `/etc`, o kernel segue-o a partir da raiz verdadeira, e a auditoria lê o host em vez da imagem.
- **`..` dentro de links.** Um link para `../../../../etc` sai da árvore.
- **TOCTOU** (*time of check to time of use*). Verificar com `realpath()` e abrir depois deixa um intervalo em que alguém troca um diretório por um link.

O `chroot()` resolvia os dois primeiros, mas exige root, altera o processo inteiro e não resolve a troca de ficheiros. O `openat2()` com `RESOLVE_IN_ROOT` faz isto no kernel, mas é só do Linux 5.6 em diante e não diz que diretórios atravessou, que é algo de que as regras precisam.

### Um componente de cada vez

`resolve()` mantém uma pilha de descritores de diretórios abertos, e nunca volta a usar um caminho completo:

```text
/etc/ssh/sshd_config

fds[0] = raiz
fds[1] = openat(fds[0], "etc", O_DIRECTORY | O_NOFOLLOW)
fds[2] = openat(fds[1], "ssh", O_DIRECTORY | O_NOFOLLOW)
nome final = "sshd_config", relativo a fds[2]
```

Para cada componente:

1. `fstatat(..., AT_SYMLINK_NOFOLLOW)` diz o que lá está, sem seguir nada.
2. **Se for um diretório**, abre-o com `openat()` e `O_NOFOLLOW`. Se entre os dois passos alguém o trocou por um link, o `openat()` falha, e isso é um erro em vez de «não existe».
3. **Se for um link**, `follow()` lê o destino com `readlinkat()` e põe-no à frente do que faltava resolver. Um destino absoluto esvazia a pilha até `fds[0]`, a raiz da auditoria e não a do host.
4. **Se for `..`**, `climb()` fecha o último descritor. Em `fds[0]` já não sobe mais, tal como num `chroot`.

Um descritor aponta para um diretório concreto, e não para um nome. Depois de aberto, mudar o nome ou trocar o caminho não muda aquilo que se está a ler.

### Abrir o ficheiro final

`hg_root_read()` verifica o tipo duas vezes:

- **Antes de abrir**, porque abrir um dispositivo pode ter efeitos.
- **Depois**, com `fstat()` no descritor já aberto. O dono, o modo e o conteúdo vêm do mesmo ficheiro, mesmo que o nome tenha passado para outro.

As opções de abertura têm cada uma o seu motivo:

| Opção | Porquê |
| :--- | :--- |
| `O_NOFOLLOW` | O nome final não pode ter passado a ser um link |
| `O_NONBLOCK` | Se foi trocado por uma FIFO, não fica à espera de quem escreva |
| `O_NOCTTY` | Um terminal não passa a controlar o processo |
| `O_CLOEXEC` | O descritor não passa para outro programa, caso algum dia haja um |

### Limites

| Limite | Valor | O que evita |
| :--- | :--- | :--- |
| Links num caminho | 40, como no kernel | Ciclos |
| Passos depois de links | 1 000 000 em toda a auditoria | Milhares de nomes, cada um com links longos |
| Diretórios abertos num caminho | 64 | Esgotar os descritores |
| Profundidade ao percorrer uma árvore | 32 | O mesmo, na recursão |
| Texto por resolver | 64 KiB | Links que crescem ao serem seguidos |

O segundo foi um achado da auditoria do projeto: o limite de 40 links era por caminho, e com 10 000 caminhos isso dava horas de trabalho.

### Três respostas, não duas

As funções devolvem `HG_IO_OK`, `HG_IO_MISSING` ou `HG_IO_ERROR`. «Não existe» permite dizer que uma regra não se aplica; «não consegui ler» nunca permite. Um link partido é um erro, porque o nome está lá e alguém o pôs.

### Quem pode trocar o ficheiro

Um `sshd_config` de root com modo `0600` não vale muito dentro de um diretório que outra pessoa pode alterar: pode trocá-lo por outro. Enquanto resolve o caminho, `look_up()` guarda em `root->weak` os diretórios onde isso é possível. As regras de permissões usam essa lista, e o *sticky bit* é tido em conta.

---

## Parsers sem dependências

Regras comuns a todos:

- **Trabalham com ponteiro e tamanho**, e não com strings terminadas em NUL. Um NUL no meio de um ficheiro é um erro, porque esconderia o que vem depois dele. Alguns copiam cada linha para um buffer próprio, que já tem o NUL no fim, e só então a cortam em palavras.
- **Não usam `strtok`, `atoi`, `sscanf` nem `strcpy`.** Os números são lidos dígito a dígito, com o limite verificado.
- **Seguem o programa verdadeiro, não a documentação.** Cada um foi escrito a ler o código-fonte de quem consome o ficheiro.
- **Na dúvida, erro.** O que o programa verdadeiro aceita e o parser não percebe aparece no relatório com o ficheiro e a linha.

### `sshconf`: a primeira ocorrência ganha

No `sshd_config` conta o **primeiro** valor de cada opção, e não o último. Isto muda o resultado quando há `Include`, porque o ficheiro incluído entra no lugar da linha:

```text
Include /etc/ssh/sshd_config.d/*.conf   <- PermitRootLogin yes aqui dentro ganha
PermitRootLogin no                      <- já não conta
```

Dificuldades:

- **Blocos `Match`.** Um valor fraco num deles conta, porque alguma ligação o pode receber. `Match all` volta ao âmbito global.
- **O âmbito num `Include`.** Um `Match` dentro de um ficheiro incluído acaba com esse ficheiro, mas um `Include` dentro de um `Match` herda a condição.
- **Valores por omissão.** Uma opção ausente não é um `pass`: o OpenSSH aceita passwords se ninguém disser nada.

O parser pede os ficheiros incluídos a `audit.c` através de uma função que recebe como argumento. Assim continua sem saber nada de caminhos.

### `sudoers`: uma gramática, não linhas

```text
User_Alias  ADMINS = ana, \
                     rui
ADMINS      ALL = (root) NOPASSWD: /bin/ls, PASSWD: ALL
```

Aqui cortar por espaços não chega. Há continuação de linhas, aspas, escapes, `#` que é comentário ou UID consoante o que vem a seguir, aliases usados antes de serem definidos, e etiquetas como `NOPASSWD:` que passam para os comandos seguintes da mesma lista. No exemplo, `ALL` volta a pedir password.

`struct lexer` tem o cursor, o fim e a linha atual, e `peek()` devolve NUL depois do fim. Nenhuma leitura sai do buffer, e quem chama não precisa de o verificar. Os aliases guardam-se, e só no fim se segue quem chega a `ALL`, com proteção contra ciclos.

### `passwd`: o que não está lá também conta

`/etc/passwd` tem sete campos separados por `:`. O parser é curto, mas tem cuidado com:

- **UIDs estranhos.** `0`, `00` e `4294967296` não podem ser confundidos: o valor é acumulado em 64 bits e comparado com o máximo de 32.
- **Entradas NIS** (`+` e `-`), que trazem contas de outro sítio, e por isso são um erro.
- **O campo da password nunca aparece no relatório.** Só a conta e a linha, mesmo que lá esteja um hash.

### `netlisten`: ler o kernel em vez de chamar o `ss`

Os sockets vêm de `/proc/net/tcp`, `tcp6`, `udp` e `udp6`, em texto hexadecimal:

```text
  sl  local_address rem_address   st
   0: 00000000:0016 00000000:0000 0A
```

`0016` é a porta 22 e `0A` é o estado *listen*. O kernel escreve cada palavra de 32 bits do endereço na ordem de bytes da máquina, e por isso `127.0.0.1` aparece como `0100007F` em x86. O parser só precisa de saber se o endereço é «todas as interfaces», que são zeros em qualquer ordem. A exceção é `::ffff:0.0.0.0`, em que aceita as duas ordens.

Um socket UDP não tem estado de escuta: conta se não estiver ligado a ninguém.

### Baseline: JSON de um ficheiro que não é de confiança

`--baseline` lê um relatório anterior. O leitor de JSON segue a RFC 8259 e é mais exigente do que ela onde uma ambiguidade esconderia um achado:

- Verifica UTF-8, escapes e pares substitutos (`\ud83d\ude00`), e recusa `\u0000`.
- Recusa chaves repetidas nos objetos que lhe interessam. Dois leitores podiam escolher valores diferentes.
- Limita o aninhamento a 16 níveis, porque o leitor é recursivo e a pilha não é infinita.
- Recusa texto depois do fim.

**A comparação é por regra e por texto, sem o número da linha.** Acrescentar um comentário no início de um ficheiro não torna os achados novos. Cada achado conhecido só serve uma vez: se o mesmo problema aparecer numa segunda linha, essa é nova.

Os erros nunca são aceites. Uma baseline não pode transformar «não consegui ler» em «está tudo bem».

---

## Perfis

`--profile` diz que tipo de sistema é este. É sempre o utilizador que o diz. Se fosse detetado, um ficheiro dentro da árvore podia desligar regras.

| Perfil | O que muda |
| :--- | :--- |
| `server` | Nada. É o valor por omissão |
| `container` | As 12 regras do kernel do host ficam `skipped`, e nada é lido para elas |
| `workstation` | `HG008` aceita encaminhamento IPv4 e `HG015` aceita `suid_dumpable = 2` |

`profile.c` tem tudo num só sítio: a lista das regras e a nota de cada uma. Um teste confirma que nenhuma regra é saltada sem nota. A nota aparece nos cinco formatos, porque um limiar mais largo que não se vê é pior do que não haver perfil.

O estado `skipped` não é `pass`. Se o perfil saltar tudo o que foi pedido, a auditoria sai com `3`.

---

## Determinismo byte a byte

O mesmo sistema dá sempre os mesmos bytes. Isto permite comparar relatórios com `diff`, usar um como baseline e ter testes de referência exatos. O que o garante:

- **Nada do ambiente entra no relatório:** nem data, nem nome da máquina, nem duração.
- **A ordem dos diretórios não conta.** O `readdir()` devolve os nomes pela ordem do sistema de ficheiros, e por isso `hg_root_names()` ordena-os sempre.
- **Os achados são ordenados por bytes** com `strcmp()`, e os repetidos são retirados. Não há `strcoll()` nem `setlocale()`: o idioma da máquina não muda a ordem.
- **Em empates, a ordem está definida.** O `qsort()` não é estável, e quando dois textos são iguais fica o que tem o menor número de linha.
- **Os números são escritos à mão**, sem separadores que dependam do idioma.
- **Cada formato tem o seu escape.** No texto, um byte não imprimível fica `\x1b`. No JSON, UTF-8 inválido passa a `U+FFFD` e os caracteres invisíveis a `\u`. No Markdown, o que vem do sistema fica em *code spans*, com `` ` `` e `|` escapados. No HTML, o texto passa primeiro pelo escape do formato de texto, que só deixa ASCII imprimível, e depois `&`, `<`, `>`, `"` e `'` ficam como entidades. A página não tem scripts nem carrega nada, e a sua Content-Security-Policy proíbe-o mesmo que um escape falhasse.

Os testes comparam `tests/golden/*` com a saída do binário, byte a byte, nos cinco formatos. Correm como root, porque os donos dos ficheiros fazem parte do resultado. O CI também confirma que o SARIF, o Markdown e o HTML dizem o mesmo que o JSON no próprio runner.

**A exceção** são os sockets: a máquina pode abrir uma porta entre duas auditorias. Não é falta de determinismo, é outro sistema.

---

## Memória, sanitizers e Valgrind

### Um só sítio que aloca

`hg_resize()` é a única função que chama `realloc()`. Verifica se a multiplicação transborda e, se faltar memória, termina com o código `3`. Nenhum outro ficheiro trata um `NULL` de `malloc`, e não há um relatório parcial que pareça completo. `hg_grow()` duplica a capacidade, para que acrescentar `n` itens custe `O(n)`.

`struct hg_buf` e `struct hg_list` começam a zeros, e são válidos sem qualquer inicialização. Libertar um vazio não faz nada.

### O que cada ferramenta vê

| Ferramenta | Encontra | Não encontra |
| :--- | :--- | :--- |
| `-Werror` com `-Wconversion`, `-Wshadow`, `-Wcast-qual` | Conversões que perdem bits e nomes escondidos, em todo o código | O que depende dos dados |
| cppcheck | Padrões suspeitos, sem executar | Muito do que atravessa funções |
| ASan | Acesso fora dos limites, uso depois de libertar, fugas | Leitura de memória não inicializada |
| UBSan | Overflow com sinal, shifts e alinhamentos inválidos | Erros de memória no heap |
| Valgrind | Valores não inicializados, e o binário normal sem instrumentação | Overflows na pilha |

ASan e Valgrind não funcionam juntos, e por isso são jobs separados. O `_FORTIFY_SOURCE` também fica desligado com os sanitizers: as suas funções escondem-lhes erros.

O CI corre a suite completa com GCC e Clang, com ASan e UBSan, e com Valgrind, sempre como utilizador normal e como root. No Valgrind, uma fuga de memória faz o job falhar, mesmo que ainda haja um ponteiro para ela.

**O que isto garante, e o que não garante.** Mostra que os caminhos que os testes percorrem não têm estes erros. Não prova que não existam noutros. Para alargar esses caminhos há:

- **Mutações fixas**: `test_mutations.c` altera ficheiros válidos milhares de vezes, com uma semente constante, e corre em todos os jobs.
- **Fuzzing com libFuzzer** nas auditorias, sobre cada parser.
- **Avarias de propósito**: muda-se um operador no código e vê-se se algum teste falha. Um que não falhe mostra um caso por testar.

### Proteções do binário

PIE, RELRO completo com `BIND_NOW`, pilha não executável, *stack protector* e `_FORTIFY_SOURCE=2`. São uma segunda barreira: se houver um erro de memória, tornam-no mais difícil de explorar. O CI lê-as do binário com `readelf`, em vez de confiar nas opções do Makefile.

---

## Perguntas de entrevista

**Porquê C e não Rust ou Go?**
O objetivo era um binário pequeno, sem dependências, que corresse em qualquer Linux com um compilador. O custo é ter de provar a segurança de memória com testes, limites e ferramentas. Em Rust, uma boa parte vinha do compilador, mas a resolução de caminhos, os limites e a semântica de cada ficheiro seriam o mesmo trabalho.

**Como evitas um *path traversal* com `--root`?**
Nunca passo um caminho completo ao kernel. Abro um componente de cada vez com `openat()` e `O_NOFOLLOW`, leio os links à mão, e um destino absoluto recomeça na raiz da auditoria. O `..` tira um elemento da pilha de descritores, e no fundo não tira nada.

**E se alguém trocar um ficheiro a meio?**
Depois de aberto, trabalho com o descritor, e o dono, o modo e o conteúdo vêm todos dele. Se um diretório passar a link entre a verificação e a abertura, o `O_NOFOLLOW` faz a abertura falhar, e isso é um erro. Entre ficheiros diferentes não há uma fotografia única do sistema, e isso é um limite conhecido.

**Porque é que um erro não é um `fail`?**
São respostas diferentes. `fail` é «vi um problema» e `error` é «não sei». Ambos impedem o sucesso, mas quem lê o relatório tem de fazer coisas diferentes.

**Como sabes que os teus parsers fazem o mesmo que o programa verdadeiro?**
Li o código de cada um, e onde foi possível comparei os dois com centenas ou milhares de ficheiros gerados ao acaso: `sshd -T`, `cvtsudoers`, a glibc, a libpam, `modprobe --showconfig` e `xinetd -d`. [SECURITY_AUDIT.md](SECURITY_AUDIT.md) diz o que foi comparado e onde diferem.

**Porque não usaste uma biblioteca de JSON?**
Só preciso de ler um formato, o meu. Uma biblioteca traria mais código para rever do que as poucas centenas de linhas deste leitor, e a maioria aceita chaves repetidas em silêncio, o que aqui esconderia um achado.

**O que mudarias?**
Três coisas. Um fuzzer permanente no CI, e não só nas auditorias. A leitura de `/etc/sysctl.d`, para ver se um valor sobrevive a um reinício. E a ordem das linhas do PAM: a `HG027` confirma que o bloqueio existe, mas não que esteja no sítio certo da pilha.
