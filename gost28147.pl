#!/usr/bin/perl
use strict;
use warnings;
use Getopt::Long;

# =============================
# S-boxes (built-in)
# =============================
my %SBOXES = (
  default => [
    [ 4, 10,  9,  2, 13,  8,  0, 14,  6, 11,  1, 12,  7, 15,  5,  3 ],
    [14, 11,  4, 12,  6, 13, 15, 10,  2,  3,  8,  1,  0,  7,  5,  9 ],
    [ 5,  8,  1, 13, 10,  3,  4,  2, 14, 15, 12,  7,  6,  0,  9, 11 ],
    [ 7, 13, 10,  1,  0,  8,  9, 15, 14,  4,  6, 12, 11,  2,  5,  3 ],
    [ 6, 12,  7,  1,  5, 15, 13,  8,  4, 10,  9, 14,  0,  3, 11,  2 ],
    [ 4, 11, 10,  0,  7,  2,  1, 13,  3,  6,  8,  5,  9, 12, 15, 14 ],
    [13, 11,  4,  1,  3, 15,  5,  9,  0, 10, 14,  7,  6,  8,  2, 12 ],
    [ 1, 15, 13,  0,  5,  7, 10,  4,  9,  2,  3, 14,  6, 11,  8, 12 ],
  ],
  cryptopro => [
    [ 1,  7, 14, 12,  4,  2, 13,  8, 11,  0,  3,  5,  6, 15, 10,  9 ],
    [14, 11,  4,  7,  0,  9, 15,  5,  8,  3, 10, 13,  6, 12,  1,  2 ],
    [13,  2,  8,  4,  6, 15, 11,  1, 10,  9,  3, 14,  5,  0, 12,  7 ],
    [ 1, 15, 13,  8, 10,  3,  7,  4, 12,  5,  6, 11,  0, 14,  9,  2 ],
    [ 7, 11,  4,  1,  9, 12, 14,  2,  0,  6, 10, 13, 15,  3,  5,  8 ],
    [ 2,  1, 14,  7,  4, 10,  8, 13, 15, 12,  9,  0,  3,  5,  6, 11 ],
    [ 4,  3,  2, 12,  9,  5, 15, 10, 11, 14,  1,  7,  6,  0,  8, 13 ],
    [ 4, 11,  2, 14, 15,  0,  8, 13,  3, 12,  9,  7,  5, 10,  6,  1 ],
  ],
);

sub _rotl {
  my ($x, $n) = @_;
  return (($x << $n) & 0xFFFFFFFF) | (($x & 0xFFFFFFFF) >> (32 - $n));
}

sub _f {
  my ($data, $subkey, $sbox) = @_;
  my $sum = ($data + $subkey) & 0xFFFFFFFF;
  my $out = 0;
  for my $i (0..7) { my $n = ($sum >> ($i*4)) & 0xF; $out |= ($sbox->[$i][$n] & 0xF) << ($i*4); }
  return _rotl($out, 11);
}

sub _make_key_schedule {
  my ($key) = @_;
  die "Key must be 32 bytes" unless defined $key && length($key) == 32;
  my @sched;
  for my $i (0..7) { $sched[$i] = unpack('N', substr($key, $i*4, 4)); }
  return \@sched;
}

sub _enc_block_lr {
  my ($left, $right, $ks, $sbox) = @_;
  my @idx = (0..7, 0..7, 0..7, reverse 0..7);
  my ($a1,$a0) = ($left, $right);
  for my $i (0..30) { my $t=$a0; $a0 = ($a1 ^ _f($a0,$ks->[$idx[$i]],$sbox)) & 0xFFFFFFFF; $a1=$t; }
  my $y1 = ($a1 ^ _f($a0,$ks->[$idx[31]],$sbox)) & 0xFFFFFFFF; my $y0 = $a0;
  return ($y1,$y0);
}

sub _dec_block_lr {
  my ($left, $right, $ks, $sbox) = @_;
  my @idx = reverse( (0..7, 0..7, 0..7, reverse 0..7) );
  my ($a1,$a0) = ($left, $right);
  for my $i (0..30) { my $t=$a0; $a0 = ($a1 ^ _f($a0,$ks->[$idx[$i]],$sbox)) & 0xFFFFFFFF; $a1=$t; }
  my $y1 = ($a1 ^ _f($a0,$ks->[$idx[31]],$sbox)) & 0xFFFFFFFF; my $y0 = $a0;
  return ($y1,$y0);
}

sub _pad_pkcs7 {
  my ($data, $bs) = @_;
  my $pad = $bs - (length($data) % $bs);
  $pad = $bs if $pad == 0;
  return $data . chr($pad) x $pad;
}

sub _unpad_pkcs7 {
  my ($data) = @_;
  return $data if length($data) == 0;
  my $pad = ord(substr($data, -1));
  return $data if $pad < 1 || $pad > 8 || $pad > length($data);
  my $tail = substr($data, -$pad);
  return $data if $tail ne (chr($pad) x $pad);
  return substr($data, 0, length($data) - $pad);
}

sub gost_encrypt {
  my ($pt, $key, %opts) = @_;
  my $mode = lc($opts{mode} || 'ecb');
  my $iv   = $opts{iv};
  my $sbox = $SBOXES{ $opts{sbox} || 'default' } || $SBOXES{default};
  my $ks   = _make_key_schedule($key);

  my $ct = '';
  if ($mode eq 'ecb') {
    my $data = _pad_pkcs7($pt, 8);
    for my $blk (unpack('(a8)*', $data)) {
      my ($l,$r) = unpack('VV', $blk);
      ($l,$r) = _enc_block_lr($l,$r,$ks,$sbox);
      $ct .= pack('VV',$l,$r);
    }
  } elsif ($mode eq 'cbc') {
    die "IV required for CBC" unless defined $iv && length($iv) == 8;
    my $prev = $iv;
    my $data = _pad_pkcs7($pt, 8);
    for my $blk (unpack('(a8)*', $data)) {
      my ($l,$r) = unpack('VV', $blk);
      $l ^= unpack('V', substr($prev,0,4));
      $r ^= unpack('V', substr($prev,4,4));
      ($l,$r) = _enc_block_lr($l,$r,$ks,$sbox);
      my $out = pack('VV',$l,$r);
      $ct  .= $out;
      $prev = $out;
    }
  } elsif ($mode eq 'cfb') {
    die "IV required for CFB" unless defined $iv && length($iv) == 8;
    my $prev = $iv;
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = _enc_block_lr(unpack('VV',$prev), $ks, $sbox);
      my $gamma = pack('VV',$el,$er);
      my $out = $blk ^ $gamma;
      $ct   .= $out;
      $prev  = $out;
    }
  } elsif ($mode eq 'ofb') {
    die "IV required for OFB" unless defined $iv && length($iv) == 8;
    my $gamma = $iv;
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = _enc_block_lr(unpack('VV',$gamma), $ks, $sbox);
      $gamma = pack('VV',$el,$er);
      $ct .= $blk ^ $gamma;
    }
  } elsif ($mode eq 'ctr') {
    die "IV (counter) required for CTR" unless defined $iv && length($iv) == 8;
    my $ctr = $iv;
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = _enc_block_lr(unpack('VV',$ctr), $ks, $sbox);
      my $gamma = pack('VV',$el,$er);
      $ct .= $blk ^ $gamma;
      my $hi = unpack('V', substr($ctr,0,4));
      my $lo = unpack('V', substr($ctr,4,4));
      $lo = ($lo + 1) & 0xFFFFFFFF;
      $ctr = pack('VV', $hi, $lo);
    }
  } elsif ($mode eq 'gamma') { # GOST 28147 gamma (sync) mode
    die "IV required for gamma" unless defined $iv && length($iv) == 8;
    my $s1 = substr($iv,0,4);
    my $s2 = substr($iv,4,4);
    for my $blk (unpack('(a8)*', $pt)) {
      my ($el,$er) = _enc_block_lr(unpack('VV', $s1.$s2), $ks, $sbox);
      my $gamma = pack('VV',$el,$er);
      $ct .= $blk ^ $gamma;
      my $v1 = (unpack('V',$s1) + 0x01010101) & 0xFFFFFFFF;
      my $v2 = (unpack('V',$s2) + 0x01010401) & 0xFFFFFFFF;
      $s1 = pack('V',$v1);
      $s2 = pack('V',$v2);
    }
  } else {
    die "Unknown mode: $mode";
  }
  return $ct;
}

sub gost_decrypt {
  my ($ct, $key, %opts) = @_;
  my $mode = lc($opts{mode} || 'ecb');
  my $iv   = $opts{iv};
  my $sbox = $SBOXES{ $opts{sbox} || 'default' } || $SBOXES{default};
  my $ks   = _make_key_schedule($key);

  my $pt = '';
  if ($mode eq 'ecb') {
    for my $blk (unpack('(a8)*', $ct)) {
      my ($l,$r) = unpack('VV', $blk);
      ($l,$r) = _dec_block_lr($l,$r,$ks,$sbox);
      $pt .= pack('VV',$l,$r);
    }
    $pt = _unpad_pkcs7($pt);
  } elsif ($mode eq 'cbc') {
    die "IV required for CBC" unless defined $iv && length($iv) == 8;
    my $prev = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($l,$r) = unpack('VV', $blk);
      my ($pl,$pr) = _dec_block_lr($l,$r,$ks,$sbox);
      $pl ^= unpack('V', substr($prev,0,4));
      $pr ^= unpack('V', substr($prev,4,4));
      $pt .= pack('VV',$pl,$pr);
      $prev = $blk;
    }
    $pt = _unpad_pkcs7($pt);
  } elsif ($mode eq 'cfb') {
    die "IV required for CFB" unless defined $iv && length($iv) == 8;
    my $prev = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = _enc_block_lr(unpack('NN',$prev), $ks, $sbox);
      my $gamma = pack('NN',$el,$er);
      my $out = $blk ^ $gamma;
      $pt   .= $out;
      $prev  = $blk;
    }
  } elsif ($mode eq 'ofb') {
    die "IV required for OFB" unless defined $iv && length($iv) == 8;
    my $gamma = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = _enc_block_lr(unpack('NN',$gamma), $ks, $sbox);
      $gamma = pack('NN',$el,$er);
      $pt .= $blk ^ $gamma;
    }
  } elsif ($mode eq 'ctr') {
    die "IV (counter) required for CTR" unless defined $iv && length($iv) == 8;
    my $ctr = $iv;
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = _enc_block_lr(unpack('NN',$ctr), $ks, $sbox);
      my $gamma = pack('NN',$el,$er);
      $pt .= $blk ^ $gamma;
      my $hi = unpack('N', substr($ctr,0,4));
      my $lo = unpack('N', substr($ctr,4,4));
      $lo = ($lo + 1) & 0xFFFFFFFF;
      $ctr = pack('NN', $hi, $lo);
    }
  } elsif ($mode eq 'gamma') {
    die "IV required for gamma" unless defined $iv && length($iv) == 8;
    my $s1 = substr($iv,0,4);
    my $s2 = substr($iv,4,4);
    for my $blk (unpack('(a8)*', $ct)) {
      my ($el,$er) = _enc_block_lr(unpack('NN', $s1.$s2), $ks, $sbox);
      my $gamma = pack('NN',$el,$er);
      $pt .= $blk ^ $gamma;
      my $v1 = (unpack('N',$s1) + 0x01010101) & 0xFFFFFFFF;
      my $v2 = (unpack('N',$s2) + 0x01010401) & 0xFFFFFFFF;
      $s1 = pack('N',$v1);
      $s2 = pack('N',$v2);
    }
  } else {
    die "Unknown mode: $mode";
  }
  return $pt;
}

sub gost_mac {
  my ($data, $key, %opts) = @_;
  my $sbox = $SBOXES{ $opts{sbox} || 'default' } || $SBOXES{default};
  my $ks   = _make_key_schedule($key);
  my $R = "\0" x 8;
  my $len = length($data);
  my $pad_len = (8 - ($len % 8)) % 8;
  my $padded = $data . ("\0" x $pad_len);
  for my $blk (unpack('(a8)*', $padded)) {
    my ($rl,$rr) = unpack('NN', $R);
    my ($bl,$br) = unpack('NN', $blk);
    $rl ^= $bl; $rr ^= $br;
    ($rl,$rr) = _enc_block_lr($rl,$rr,$ks,$sbox);
    $R = pack('NN',$rl,$rr);
  }
  return substr($R, 4, 4); # 32-bit MAC
}

sub _hex_or_raw_to_bytes {
  my ($s) = @_;
  return '' unless defined $s;
  if ($s =~ /^[0-9a-fA-F]+$/ && (length($s) % 2) == 0) {
    return pack('H*', $s);
  }
  return $s;
}

sub _usage {
  print <<"H";
Usage: perl gost28147.pl --encrypt|--decrypt [options] < data
  --encrypt | --decrypt     Action
  --mode=ecb|cbc|cfb|ofb|ctr|gamma
  --key=HEX                 64 hex chars (256-bit key)
  --iv=HEX                  16 hex chars (for CBC/CFB/OFB/CTR/gamma)
  --sbox=name               default|cryptopro (default: default)
  --mac                     Compute MAC (32-bit) over stdin
  --test                    Run quick self-test
H
}

sub run_tests {
  my $key = pack('H*','ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100');
  my $pt  = pack('H*','1122334455667788');
  my $ct  = gost_encrypt($pt,$key, mode=>'ecb', sbox=>'default');
  # Known vector for Magma (GOST 28147) with this sbox is implementation-specific;
  # we validate decrypt(encrypt(pt)) == pt and CBC roundtrip.
  my $pt_back = gost_decrypt($ct,$key, mode=>'ecb', sbox=>'default');
  print "ECB roundtrip: ", ($pt_back eq $pt ? "PASS" : "FAIL"), "\n";
  my $iv = pack('H*','1234567890abcdef');
  my $cbc_ct = gost_encrypt($pt,$key, mode=>'cbc', iv=>$iv);
  my $cbc_pt = gost_decrypt($cbc_ct,$key, mode=>'cbc', iv=>$iv);
  print "CBC roundtrip: ", ($cbc_pt eq $pt ? "PASS" : "FAIL"), "\n";
  my $mac = gost_mac($pt,$key);
  print "MAC len: ", length($mac)==4 ? "PASS" : "FAIL", "\n";
}

sub main {
  my ($do_enc,$do_dec,$do_test,$do_mac);
  my ($key_hex,$iv_hex,$mode,$sbox);
  GetOptions(
    'encrypt' => \$do_enc,
    'decrypt' => \$do_dec,
    'test'    => \$do_test,
    'mac'     => \$do_mac,
    'key=s'   => \$key_hex,
    'iv=s'    => \$iv_hex,
    'mode=s'  => \$mode,
    'sbox=s'  => \$sbox,
  ) or return _usage();

  if ($do_test) { run_tests(); return; }
  if ($do_mac) {
    die "--key required" unless defined $key_hex;
    my $key = pack('H*',$key_hex);
    my $in = do { local $/; <STDIN> };
    my $mac = gost_mac($in,$key, sbox=>$sbox||'default');
    print unpack('H*',$mac), "\n";
    return;
  }
  return _usage() unless $do_enc || $do_dec;
  die "--key required" unless defined $key_hex;
  my $key = pack('H*',$key_hex);
  my $iv  = defined($iv_hex) ? pack('H*',$iv_hex) : undef;
  $mode ||= 'ecb';

  my $in = do { local $/; <STDIN> };
  $in = _hex_or_raw_to_bytes($in);

  my $out = $do_enc ? gost_encrypt($in,$key, mode=>$mode, iv=>$iv, sbox=>$sbox)
                    : gost_decrypt($in,$key, mode=>$mode, iv=>$iv, sbox=>$sbox);
  print unpack('H*',$out), "\n";
}

main();


